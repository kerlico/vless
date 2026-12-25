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

int main() {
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
