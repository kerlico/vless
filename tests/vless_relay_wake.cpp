#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <future>
#include <sys/resource.h>
#include <unistd.h>

// This test builds the header-only shard in isolation. Overload just its byte
// buffer read so a second post lands after readiness but before the first read.
// The actual pipe, kernel event loop and queue are unchanged.
static void post_during_drain();
static ssize_t read(int fd, uint8_t* bytes, size_t len) {
    post_during_drain();
    return ::read(fd, static_cast<void*>(bytes), len);
}

#include "relay_reactor.hpp"

using namespace kerlico::vless;
using namespace std::chrono_literals;

static VlessRelayShard* active;
static std::promise<void> nested;

static void post_during_drain() {
    static bool once = false;
    if (once) return;
    once = true;
    active->post_task([](VlessRelayShard&) { nested.set_value(); });
}

struct TestSession final : ReactorSession {
    bool attached = false;
    void on_attach(VlessRelayShard&, int64_t) noexcept override { attached = true; }
    void on_timer(VlessRelayShard&, int64_t) noexcept override {}
    bool reenter = false;
    void force_close(VlessRelayShard& shard) noexcept override {
        if (reenter) shard.close_owner_sync(owner_tag);
        shard.detach_session(this);
    }
};

// Model one multishot POLLIN completion with unread client bytes. No more
// input arrives, so only an explicit continuation can finish the uplink.
static void test_tick_resume() {
    struct Shard {
        bool proactor = false;
        int resumes = 0;
        bool is_proactor_recv_fd(int) const { return proactor; }
        void requeue_read(int fd) {
            assert(fd == 7);
            ++resumes;
        }
    };
    struct Session {
        int client_fd_ = 7;
        bool closed = false;
        bool client_eof_ = false;
        bool close_on_flush = false;
        size_t pending = 30464;
        size_t writable = 30464;
        void kick_client_tx(Shard&) {}
        void kick_target_tx(Shard&) { pending -= std::min(pending, writable); }
        void maybe_finish_or_update(Shard&) { closed = close_on_flush; }
        bool target_tx_idle() const { return pending == 0; }
    };

    Shard shard;
    Session s;
    s.writable = 16384;
    flush_tcp_tick(s, shard);
    assert(s.pending > 0 && shard.resumes == 0);
    flush_tcp_tick(s, shard);
    assert(s.pending == 0 && shard.resumes == 1);
    flush_tcp_tick(s, shard);
    assert(shard.resumes == 1);

    Session eof, closing, proactor;
    eof.client_eof_ = true;
    closing.close_on_flush = true;
    flush_tcp_tick(eof, shard);
    flush_tcp_tick(closing, shard);
    shard.proactor = true;
    flush_tcp_tick(proactor, shard);
    assert(shard.resumes == 1);
}

int main() {
    test_tick_resume();
    auto shard = std::make_unique<VlessRelayShard>();
    active = shard.get();
    auto second = nested.get_future();
    assert(shard->start());
    shard->post_task([](VlessRelayShard&) {});
    assert(second.wait_for(3s) == std::future_status::ready);

    // Both earlier tasks have left the queue. This post needs a fresh wake.
    std::promise<void> done;
    auto third = done.get_future();
    shard->post_task([&](VlessRelayShard&) { done.set_value(); });
    assert(third.wait_for(3s) == std::future_status::ready);
    // Exercise both queues and the stack-owned completion while the shard
    // drains bursts. A lost owner-close wake must fail this test promptly.
    auto bursts = std::async(std::launch::async, [&] {
        for (int i = 0; i < 64; ++i) {
            auto session = std::make_shared<TestSession>();
            session->owner_tag = session.get();
            shard->post_attach(session);
            int count = 0;
            for (int j = 0; j < 128; ++j) {
                shard->post_task([&](VlessRelayShard&) { ++count; });
            }
            shard->close_owner_sync(session.get());
            assert(count == 128 && session->attached && session->closed);
        }
    });
    assert(bursts.wait_for(5s) == std::future_status::ready);
    bursts.get();
    auto first = std::make_shared<TestSession>();
    auto last = std::make_shared<TestSession>();
    first->owner_tag = last->owner_tag = shard.get();
    last->reenter = true;
    shard->post_attach(first);
    shard->post_attach(last);
    auto closing = std::async(std::launch::async, [&] { shard->close_owner_sync(shard.get()); });
    assert(closing.wait_for(3s) == std::future_status::ready);
    closing.get();
    assert(first->closed && last->closed);
    // Exercise rapid add_fd/del_fd churn to verify event teardown & FD release.
    auto churn = std::async(std::launch::async, [&] {
        for (int i = 0; i < 128; ++i) {
            int sp[2] = {-1, -1};
            assert(::socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
            int fd0 = sp[0];
            int fd1 = sp[1];
            std::promise<void> added;
            auto added_f = added.get_future();
            shard->post_task([fd0, &added](VlessRelayShard& s) {
                s.add_fd(fd0, kEvRead, nullptr,
                         [](void*, int, uint32_t, int64_t, VlessRelayShard&) noexcept {});
                added.set_value();
            });
            assert(added_f.wait_for(3s) == std::future_status::ready);
            std::promise<void> removed;
            auto removed_f = removed.get_future();
            shard->post_task([fd0, &removed](VlessRelayShard& s) {
                s.del_fd(fd0);
                removed.set_value();
            });
            assert(removed_f.wait_for(3s) == std::future_status::ready);
            ::close(fd0);
            ::close(fd1);
        }
    });
    assert(churn.wait_for(5s) == std::future_status::ready);
    churn.get();
    shard->stop();

    // Exhaust the test process's descriptor budget before any new shard starts.
    // A failed start must decline adoption and leave no work for the next try.
    rlimit original{};
    assert(::getrlimit(RLIMIT_NOFILE, &original) == 0);
    auto limited = original;
    limited.rlim_cur = 0;
    auto& reactor = VlessRelayReactor::instance();
    auto retry = std::make_unique<VlessRelayShard>();
    assert(::setrlimit(RLIMIT_NOFILE, &limited) == 0);
    assert(!reactor.next_shard());
    assert(!retry->start());
    retry->post_task([](VlessRelayShard&) { assert(false); });
    assert(::setrlimit(RLIMIT_NOFILE, &original) == 0);
    assert(retry->start());
    retry->close_owner_sync(retry.get());
    retry->stop();
}
