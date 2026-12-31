#include "tcp_relay.hpp"
#include "kerlico/core/parallel_crypto.hpp"
#include "vless.hpp"

namespace kerlico::vless_detail {

// The readiness path drains buffered data before reading a socket. Its
// record encoder is also used by the proactor when a prefix spans records.
bool VlessTcpReactorSession::seal_prefix_to_scratch(const uint8_t* prefix, size_t prefix_len,
                                                    const uint8_t* payload, size_t length,
                                                    size_t& out_written) noexcept {
    out_written = 0;
    if (enc_engine_) {
        auto* writer = enc_engine_->app_writer();
        if (!writer) return false;
        auto& scratch = enc_engine_->write_scratch();
        const size_t total_plain = prefix_len + length;
        if (total_plain == 0) {
            if (enc_engine_->has_pre_write()) {
                scratch.ensure_capacity(16);
                std::memcpy(scratch.data(), enc_engine_->pre_write().data(), 16);
                enc_engine_->clear_pre_write();
                enc_tx_xor(scratch.data(), 16);
                out_written = 16;
            }
            return true;
        }
        const size_t num_recs =
            (total_plain + enc::kMaxPlaintextLen - 1) / enc::kMaxPlaintextLen;
        const size_t pre_len = enc_engine_->has_pre_write() ? 16 : 0;
        const size_t needed =
            pre_len + total_plain + num_recs * enc::kRecordOverhead;
        scratch.ensure_capacity(needed);
        uint8_t* dst = scratch.data();
        size_t written = 0;
        if (pre_len > 0) {
            std::memcpy(dst, enc_engine_->pre_write().data(), 16);
            enc_engine_->clear_pre_write();
            written = 16;
        }
        if (num_recs >= kParallelBatchMinRecords &&
            prefix_len <= enc::kMaxPlaintextLen &&
            writer->can_parallel_claim(num_recs)) {
            constexpr size_t kFullRecWire =
                enc::kMaxPlaintextLen + enc::kRecordOverhead;
            const uint64_t base_seq = writer->claim_sequences(num_recs);
            std::atomic<bool> all_ok{true};
            ParallelCryptoPool::instance().try_parallel_for(
                num_recs, kParallelBatchMinRecords,
                [&](size_t b, size_t e) noexcept {
                    for (size_t r = b; r < e; ++r) {
                        const size_t logical_off = r * enc::kMaxPlaintextLen;
                        const size_t rec_plain = std::min<size_t>(
                            enc::kMaxPlaintextLen, total_plain - logical_off);
                        uint8_t* out_rec = dst + written + r * kFullRecWire;
                        size_t n = 0;
                        if (r == 0 && prefix_len > 0) {
                            if (rec_plain > prefix_len) {
                                n = writer->seal_two_into_at_seq(
                                    base_seq, out_rec, prefix, prefix_len,
                                    payload, rec_plain - prefix_len);
                            } else {
                                n = writer->seal_into_at_seq(
                                    base_seq, out_rec, prefix, rec_plain);
                            }
                        } else {
                            n = writer->seal_into_at_seq(
                                base_seq + r, out_rec,
                                payload + (logical_off - prefix_len),
                                rec_plain);
                        }
                        if (n == 0) {
                            all_ok.store(false, std::memory_order_relaxed);
                        }
                    }
                });
            if (!all_ok.load(std::memory_order_relaxed)) return false;
            written = needed;
        } else {
            size_t p1_off = 0, p2_off = 0;
            while (p1_off < prefix_len || p2_off < length) {
                const size_t take1 =
                    std::min<size_t>(enc::kMaxPlaintextLen, prefix_len - p1_off);
                const size_t take2 =
                    std::min<size_t>(enc::kMaxPlaintextLen - take1, length - p2_off);
                size_t n = 0;
                if (take1 > 0 && take2 > 0) {
                    n = writer->seal_two_into(dst + written, prefix + p1_off,
                                              take1, payload + p2_off, take2);
                } else if (take1 > 0) {
                    n = writer->seal_into(dst + written, prefix + p1_off, take1);
                } else {
                    n = writer->seal_into(dst + written, payload + p2_off, take2);
                }
                if (n == 0) return false;
                written += n;
                p1_off += take1;
                p2_off += take2;
            }
        }
        enc_tx_xor(dst, written);
        out_written = written;
        return true;
    }
    auto* writer = engine_->app_writer();
    if (!writer) return false;
    auto& scratch = engine_->write_scratch();
    const size_t total_plain = prefix_len + length;
    const size_t num_recs = std::max<size_t>(1, (total_plain + 16383) / 16384);
    const size_t needed =
        total_plain + num_recs * vl::tls13::RecordCipher::kRecordOverhead;
    scratch.ensure_capacity(needed);
    uint8_t* dst = scratch.data();

    if (total_plain == 0) {
        out_written =
            writer->seal_into(dst, kRecordApplicationData, nullptr, 0, 0);
        return out_written > 0;
    }

    if (num_recs >= kParallelBatchMinRecords && prefix_len <= 16384) {
        constexpr size_t kFullRecWire =
            16384 + vl::tls13::RecordCipher::kRecordOverhead;
        const uint64_t base_seq = writer->claim_write_sequences(num_recs);
        std::atomic<bool> all_ok{true};
        ParallelCryptoPool::instance().try_parallel_for(
            num_recs, kParallelBatchMinRecords,
            [&](size_t b, size_t e) noexcept {
                for (size_t r = b; r < e; ++r) {
                    const size_t logical_off = r * 16384;
                    const size_t rec_plain =
                        std::min<size_t>(16384, total_plain - logical_off);
                    uint8_t* out_rec = dst + r * kFullRecWire;
                    size_t n = 0;
                    if (r == 0 && prefix_len > 0) {
                        if (rec_plain > prefix_len) {
                            n = writer->seal_two_into_at_seq(
                                base_seq, out_rec, kRecordApplicationData,
                                prefix, prefix_len, payload,
                                rec_plain - prefix_len);
                        } else {
                            n = writer->seal_into_at_seq(
                                base_seq, out_rec, kRecordApplicationData,
                                prefix, rec_plain, 0);
                        }
                    } else {
                        n = writer->seal_into_at_seq(
                            base_seq + r, out_rec, kRecordApplicationData,
                            payload + (logical_off - prefix_len),
                            rec_plain, 0);
                    }
                    if (n == 0) {
                        all_ok.store(false, std::memory_order_relaxed);
                    }
                }
            });
        if (!all_ok.load(std::memory_order_relaxed)) return false;
        out_written = needed;
        return true;
    }

    size_t written = 0;
    size_t p1_off = 0;
    size_t p2_off = 0;
    while (p1_off < prefix_len || p2_off < length) {
        const size_t take1 = std::min<size_t>(16384, prefix_len - p1_off);
        const size_t take2 = std::min<size_t>(16384 - take1, length - p2_off);
        size_t n = 0;
        if (take1 > 0 && take2 > 0) {
            n = writer->seal_two_into(dst + written, kRecordApplicationData,
                                      prefix + p1_off, take1,
                                      payload + p2_off, take2);
        } else if (take1 > 0) {
            n = writer->seal_into(dst + written, kRecordApplicationData,
                                  prefix + p1_off, take1, 0);
        } else {
            n = writer->seal_into(dst + written, kRecordApplicationData,
                                  payload + p2_off, take2, 0);
        }
        if (n == 0) return false;
        written += n;
        p1_off += take1;
        p2_off += take2;
    }
    out_written = written;
    return true;
}

bool VlessTcpReactorSession::seal_prefix_to_client(const uint8_t* prefix, size_t prefix_len,
                                                   const uint8_t* payload, size_t length) noexcept {
    size_t written = 0;
    if (!seal_prefix_to_scratch(prefix, prefix_len, payload, length, written)) {
        return false;
    }
    return send_or_buffer(client_fd_, client_tx_pending_,
                          write_scratch_ref().data(), written);
}

void VlessTcpReactorSession::pump_downlink(vl::VlessRelayShard& shard, int64_t now_ms) noexcept {
    // POLLOUT may arrive in the same wave as queued, already sealed
    // records. Only the multishot reader may pull more data in this mode,
    // even between -ENOBUFS and rearm. update_masks() resumes it.
    if (shard.has_proactor() && !outer_write_direct_ && !outer_write_xor_only_) return;
    if (!client_pbuf_q_.empty() || shard.has_proactor_recv_inflight(target_fd_)) {
        // Vision has switched to raw TCP. Finish cancellation and flush
        // the last wave before splice, preserving the read notification.
        shard.requeue_read(target_fd_);
        return;
    }
    bool hit_round_cap = false;
    for (int round = 0; round < 4 && !closed && !target_eof_; ++round) {
        if (client_tx_pending_.size() >= kMaxPendingBytes) break;

        // Linux 6.12 sends nonblocking IORING_OP_SPLICE to io-wq. Use direct
        // splice on a ready socket to keep forwarding on the shard.
        if (outer_write_direct_) {
            if (client_send_inflight_) break;
            if (!client_tx_pending_.empty()) {
                if (!flush_ring(client_fd_, client_tx_pending_)) {
                    teardown(shard);
                    return;
                }
                if (!client_tx_pending_.empty()) break;
            }
            int rc = pump_direct_one_round(target_fd_, client_fd_, client_tx_pending_,
                                           shard, /*is_downlink=*/true);
            if (rc == 1) {
                last_activity_ms_ = now_ms;
                if (round == 3) hit_round_cap = true;
                continue;
            }
            if (rc == 0) {
                last_activity_ms_ = now_ms;
                break;
            }
            if (rc == -1) {
                target_eof_ = true;
                break;
            }
            teardown(shard);
            return;
        }

        if (outer_write_xor_only_) {
            if (client_send_inflight_) break;
            if (!client_tx_pending_.empty()) {
                if (!flush_ring(client_fd_, client_tx_pending_)) {
                    teardown(shard);
                    return;
                }
                if (!client_tx_pending_.empty()) break;
            }
            uint8_t* buf = shard.scratch_buf();
            ssize_t n = ::recv(target_fd_, buf, vl::VlessRelayShard::kScratchSize,
                               MSG_DONTWAIT);
            if (n == 0) {
                target_eof_ = true;
                break;
            }
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                teardown(shard);
                return;
            }
            const size_t got = static_cast<size_t>(n);
            last_activity_ms_ = now_ms;
            add_downlink(got);
            enc_tx_xor(buf, got);
            if (!send_or_buffer(client_fd_, client_tx_pending_, buf, got)) {
                teardown(shard);
                return;
            }
            if (!client_tx_pending_.empty() ||
                got < vl::VlessRelayShard::kScratchSize) {
                break;
            }
            if (round == 3) hit_round_cap = true;
            continue;
        }

        // Each readv slot reserves framing space so the eight 16 KiB payloads
        // can be sealed in place after the response header has been sent.
        if (!response_pending_ && (!use_vision_ || !vision_ || !vision_->writer_is_padding()) &&
            (!enc_engine_ || !enc_engine_->has_pre_write())) {
            if (!client_tx_pending_.empty()) {
                if (!flush_ring(client_fd_, client_tx_pending_)) {
                    teardown(shard);
                    return;
                }
                if (!client_tx_pending_.empty()) break;
            }
            if (enc_engine_) {
                auto* writer = enc_engine_->app_writer();
                if (!writer) {
                    teardown(shard);
                    return;
                }
                uint8_t* tx = shard.tls_tx_buf();
                struct iovec iov[vl::VlessRelayShard::kTlsBatchSlots];
                for (size_t k = 0; k < vl::VlessRelayShard::kTlsBatchSlots; ++k) {
                    iov[k].iov_base = tx + k * vl::VlessRelayShard::kTlsRecordSlotSize + 5;
                    iov[k].iov_len = 16384;
                }
                ssize_t n = ::readv(target_fd_, iov, vl::VlessRelayShard::kTlsBatchSlots);
                if (n == 0) {
                    target_eof_ = true;
                    break;
                }
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    if (errno == EINTR) continue;
                    teardown(shard);
                    return;
                }
                const size_t got = static_cast<size_t>(n);
                last_activity_ms_ = now_ms;
                add_downlink(got);

                const size_t num_recs = (got + 16383) / 16384;
                struct iovec out_iov[vl::VlessRelayShard::kTlsBatchSlots];
                if (num_recs >= kParallelBatchMinRecords &&
                    writer->can_parallel_claim(num_recs)) {
                    const uint64_t base_seq = writer->claim_sequences(num_recs);
                    std::atomic<bool> seal_ok{true};
                    ParallelCryptoPool::instance().try_parallel_for(
                        num_recs, kParallelBatchMinRecords,
                        [&](size_t b, size_t e) noexcept {
                            for (size_t k = b; k < e; ++k) {
                                const size_t chunk =
                                    std::min<size_t>(16384, got - k * 16384);
                                uint8_t* slot =
                                    tx + k * vl::VlessRelayShard::kTlsRecordSlotSize;
                                const size_t w = writer->seal_inplace_at_seq(
                                    base_seq + k, slot, chunk);
                                if (w == 0) {
                                    seal_ok.store(false, std::memory_order_relaxed);
                                } else {
                                    out_iov[k].iov_base = slot;
                                    out_iov[k].iov_len = w;
                                }
                            }
                        });
                    if (!seal_ok.load(std::memory_order_relaxed)) {
                        teardown(shard);
                        return;
                    }
                } else {
                    for (size_t k = 0; k < num_recs; ++k) {
                        const size_t chunk =
                            std::min<size_t>(16384, got - k * 16384);
                        uint8_t* slot =
                            tx + k * vl::VlessRelayShard::kTlsRecordSlotSize;
                        const size_t w = writer->seal_inplace(slot, chunk);
                        if (w == 0) {
                            teardown(shard);
                            return;
                        }
                        out_iov[k].iov_base = slot;
                        out_iov[k].iov_len = w;
                    }
                }
                if (is_enc_random()) {
                    for (size_t k = 0; k < num_recs; ++k) {
                        enc_tx_xor(static_cast<uint8_t*>(out_iov[k].iov_base),
                                   out_iov[k].iov_len);
                    }
                }
                if (!sendmsg_iov_or_buffer(client_fd_, client_tx_pending_,
                                           out_iov, num_recs)) {
                    teardown(shard);
                    return;
                }
                if (!client_tx_pending_.empty() ||
                    got < vl::VlessRelayShard::kTlsBatchSlots * 16384) {
                    break;
                }
                if (round == 3) hit_round_cap = true;
                continue;
            }
            auto* writer = engine_->app_writer();
            if (!writer) {
                teardown(shard);
                return;
            }
            uint8_t* tx = shard.tls_tx_buf();
            struct iovec iov[vl::VlessRelayShard::kTlsBatchSlots];
            for (size_t k = 0; k < vl::VlessRelayShard::kTlsBatchSlots; ++k) {
                iov[k].iov_base = tx + k * vl::VlessRelayShard::kTlsRecordSlotSize + 5;
                iov[k].iov_len = 16384;
            }
            ssize_t n = ::readv(target_fd_, iov, vl::VlessRelayShard::kTlsBatchSlots);
            if (n == 0) {
                target_eof_ = true;
                break;
            }
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                teardown(shard);
                return;
            }
            const size_t got = static_cast<size_t>(n);
            last_activity_ms_ = now_ms;
            add_downlink(got);

            const size_t num_recs = (got + 16383) / 16384;
            const uint64_t base_seq = writer->claim_write_sequences(num_recs);
            std::atomic<bool> seal_ok{true};
            ParallelCryptoPool::instance().try_parallel_for(
                num_recs, kParallelBatchMinRecords,
                [&](size_t b, size_t e) noexcept {
                    for (size_t k = b; k < e; ++k) {
                        const size_t chunk =
                            std::min<size_t>(16384, got - k * 16384);
                        const size_t w = writer->seal_inplace_at_seq(
                            base_seq + k,
                            tx + k * vl::VlessRelayShard::kTlsRecordSlotSize,
                            kRecordApplicationData, chunk, 0);
                        if (w == 0) {
                            seal_ok.store(false, std::memory_order_relaxed);
                        }
                    }
                });
            if (!seal_ok.load(std::memory_order_relaxed)) {
                teardown(shard);
                return;
            }
            const size_t wire_total =
                got + num_recs * vl::tls13::RecordCipher::kRecordOverhead;
            if (!send_or_buffer(client_fd_, client_tx_pending_, tx, wire_total)) {
                teardown(shard);
                return;
            }
            if (!client_tx_pending_.empty() ||
                got < vl::VlessRelayShard::kTlsBatchSlots * 16384) {
                break;
            }
            if (round == 3) hit_round_cap = true;
            continue;
        }

        // The first write can include both the VLESS response and Vision padding.
        uint8_t* buf = shard.scratch_buf();
        ssize_t n = ::recv(target_fd_, buf, 65536, MSG_DONTWAIT);
        if (n == 0) {
            target_eof_ = true;
            break;
        }
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            teardown(shard);
            return;
        }
        const size_t got = static_cast<size_t>(n);
        last_activity_ms_ = now_ms;
        add_downlink(got);

        const uint8_t kResp[2] = {vl::kVersion, 0};
        if (!use_vision_ || !vision_) {
            const bool need_resp = response_pending_;
            response_pending_ = false;
            if (!seal_prefix_to_client(need_resp ? kResp : nullptr, need_resp ? 2 : 0,
                                       buf, got)) {
                teardown(shard);
                return;
            }
            if (!client_tx_pending_.empty()) break;
            if (round == 3) hit_round_cap = true;
            continue;
        }

        bool switch_write = false;
        const bool need_resp = response_pending_;
        response_pending_ = false;
        auto& vscratch = shard.vision_scratch();
        size_t framed_len = 0;
        const uint8_t* tail_ptr = nullptr;
        size_t tail_len = 0;
        vision_->seal_write_into(buf, got, vscratch, framed_len,
                                 tail_ptr, tail_len, switch_write,
                                 need_resp ? kResp : nullptr,
                                 need_resp ? 2 : 0);
        if (!seal_prefix_to_client(nullptr, 0, vscratch.data(), framed_len)) {
            teardown(shard);
            return;
        }
        if (switch_write) {
            if (is_enc_random()) {
                outer_write_xor_only_ = true;
                if (tail_len > 0) {
                    auto& wscr = write_scratch_ref();
                    wscr.ensure_capacity(tail_len);
                    std::memcpy(wscr.data(), tail_ptr, tail_len);
                    enc_tx_xor(wscr.data(), tail_len);
                    if (!send_or_buffer(client_fd_, client_tx_pending_,
                                        wscr.data(), tail_len)) {
                        teardown(shard);
                        return;
                    }
                }
            } else {
                outer_write_direct_ = true;
                if (tail_len > 0 &&
                    !send_or_buffer(client_fd_, client_tx_pending_,
                                    tail_ptr, tail_len)) {
                    teardown(shard);
                    return;
                }
            }
        }
        maybe_retire_vision_buffers();
        if (!client_tx_pending_.empty()) break;
        if (round == 3) hit_round_cap = true;
    }

    if (hit_round_cap && !closed && !target_eof_ &&
        client_tx_pending_.size() < kMaxPendingBytes) {
        shard.requeue_read(target_fd_);
    }
}

void VlessTcpReactorSession::pump_uplink(vl::VlessRelayShard& shard, int64_t now_ms,
                                         bool only_buffered) noexcept {
    bool hit_round_cap = false;
    for (int round = 0; round < 4 && !closed && !client_eof_; ++round) {
        if (target_tx_pending_.size() >= kMaxPendingBytes) break;

        if (outer_read_direct_) {
            if (only_buffered) break;
            if (target_send_inflight_ || !target_pbuf_q_.empty()) break;
            if (!target_tx_pending_.empty()) {
                if (!flush_ring(target_fd_, target_tx_pending_)) {
                    teardown(shard);
                    return;
                }
                if (!target_tx_pending_.empty()) break;
            }
            int rc = pump_direct_one_round(client_fd_, target_fd_, target_tx_pending_,
                                           shard, /*is_downlink=*/false);
            if (rc == 1) {
                last_activity_ms_ = now_ms;
                if (round == 3) hit_round_cap = true;
                continue;
            }
            if (rc == 0) {
                last_activity_ms_ = now_ms;
                break;
            }
            if (rc == -1) {
                client_eof_ = true;
                break;
            }
            teardown(shard);
            return;
        }

        if (outer_read_xor_only_) {
            if (only_buffered) break;
            if (target_send_inflight_ || !target_pbuf_q_.empty()) break;
            if (!target_tx_pending_.empty()) {
                if (!flush_ring(target_fd_, target_tx_pending_)) {
                    teardown(shard);
                    return;
                }
                if (!target_tx_pending_.empty()) break;
            }
            uint8_t* buf = shard.scratch_buf();
            ssize_t n = ::recv(client_fd_, buf, vl::VlessRelayShard::kScratchSize,
                               MSG_DONTWAIT);
            if (n == 0) {
                client_eof_ = true;
                break;
            }
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == EINTR) continue;
                teardown(shard);
                return;
            }
            const size_t got = static_cast<size_t>(n);
            last_activity_ms_ = now_ms;
            enc_rx_xor(buf, got);
            add_uplink(got);
            if (!send_or_buffer(target_fd_, target_tx_pending_, buf, got)) {
                teardown(shard);
                return;
            }
            if (!target_tx_pending_.empty() ||
                got < vl::VlessRelayShard::kScratchSize) {
                break;
            }
            if (round == 3) hit_round_cap = true;
            continue;
        }

        if (enc_engine_ ? (!enc_engine_->app_reader() || enc_engine_->peer_closed())
                        : (!engine_->app_reader() || engine_->peer_closed())) {
            client_eof_ = true;
            break;
        }

        auto& wbuf = wire_buf_ref();
        size_t& head = wire_head_ref();
        size_t& tail = wire_tail_ref();
        if (wbuf.capacity() < 128 * 1024) {
            wbuf.ensure_capacity(128 * 1024, tail);
        }

        bool recv_filled_buf = false;
        if (!only_buffered) {
            if (head >= tail) {
                head = 0;
                tail = 0;
            } else if (head > 0 && wbuf.capacity() - tail < 16648) {
                const size_t avail = tail - head;
                std::memmove(wbuf.data(), wbuf.data() + head, avail);
                head = 0;
                tail = avail;
            }
            const size_t room = wbuf.capacity() - tail;
            if (room > 0) {
                ssize_t r = ::recv(client_fd_, wbuf.data() + tail, room, MSG_DONTWAIT);
                if (r == 0) {
                    client_eof_ = true;
                } else if (r < 0) {
                    if (errno == EINTR) continue;
                    if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        teardown(shard);
                        return;
                    }
                    if (head >= tail) break;
                } else {
                    enc_rx_xor(wbuf.data() + tail, static_cast<size_t>(r));
                    tail += static_cast<size_t>(r);
                    recv_filled_buf = (static_cast<size_t>(r) == room);
                    if (recv_filled_buf && wbuf.capacity() < 256 * 1024) {
                        wbuf.ensure_capacity(256 * 1024, tail);
                    }
                    last_activity_ms_ = now_ms;
                }
            }
        }

        if (enc_engine_) {
            auto* reader = enc_engine_->app_reader();
            if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
                bool tried_tail_coalesce = false;
                for (;;) {
                    uint8_t* rec_ptrs[16];
                    size_t rec_lens[16];
                    size_t batch_cnt = 0;
                    size_t scan = head;
                    while (batch_cnt < 16) {
                        const size_t avail = tail - scan;
                        if (avail < 5) {
                            if (!only_buffered && recv_filled_buf &&
                                !tried_tail_coalesce && !client_eof_ && avail > 0 &&
                                (wbuf.capacity() - tail) >= 16648) {
                                tried_tail_coalesce = true;
                                ssize_t r = ::recv(client_fd_, wbuf.data() + tail,
                                                   wbuf.capacity() - tail,
                                                   MSG_DONTWAIT);
                                if (r > 0) {
                                    enc_rx_xor(wbuf.data() + tail, static_cast<size_t>(r));
                                    tail += static_cast<size_t>(r);
                                    continue;
                                }
                                if (r == 0) client_eof_ = true;
                            }
                            break;
                        }
                        uint8_t* rec = wbuf.data() + scan;
                        size_t rlen = 0;
                        if (!enc::decode_header_checked(rec, rlen)) {
                            if (batch_cnt == 0) {
                                teardown(shard);
                                return;
                            }
                            break;
                        }
                        if (avail < 5 + rlen) {
                            if (!only_buffered && recv_filled_buf &&
                                !tried_tail_coalesce && !client_eof_ &&
                                (wbuf.capacity() - tail) >= (5 + rlen - avail)) {
                                tried_tail_coalesce = true;
                                ssize_t r = ::recv(client_fd_, wbuf.data() + tail,
                                                   wbuf.capacity() - tail,
                                                   MSG_DONTWAIT);
                                if (r > 0) {
                                    enc_rx_xor(wbuf.data() + tail, static_cast<size_t>(r));
                                    tail += static_cast<size_t>(r);
                                    continue;
                                }
                                if (r == 0) client_eof_ = true;
                            }
                            break;
                        }
                        rec_ptrs[batch_cnt] = rec;
                        rec_lens[batch_cnt] = 5 + rlen;
                        scan += 5 + rlen;
                        ++batch_cnt;
                    }
                    if (batch_cnt == 0) break;
                    head = scan;

                    bool ok_arr[16]{};
                    size_t plen_arr[16]{};
                    if (batch_cnt >= kParallelBatchMinRecords &&
                        reader->can_parallel_claim(batch_cnt)) {
                        const uint64_t base_seq = reader->claim_sequences(batch_cnt);
                        ParallelCryptoPool::instance().try_parallel_for(
                            batch_cnt, kParallelBatchMinRecords,
                            [&](size_t b, size_t e) noexcept {
                                for (size_t i = b; i < e; ++i) {
                                    ok_arr[i] = reader->open_inplace_at_seq(
                                        base_seq + i, rec_ptrs[i], rec_lens[i],
                                        plen_arr[i]);
                                }
                            });
                    } else {
                        for (size_t i = 0; i < batch_cnt; ++i) {
                            ok_arr[i] = reader->open_inplace(
                                rec_ptrs[i], rec_lens[i], plen_arr[i]);
                        }
                    }
                    struct iovec iov[16];
                    int iov_cnt = 0;
                    size_t total_plain = 0;
                    for (size_t i = 0; i < batch_cnt; ++i) {
                        if (!ok_arr[i]) {
                            teardown(shard);
                            return;
                        }
                        if (plen_arr[i] > 0) {
                            iov[iov_cnt].iov_base = rec_ptrs[i] + 5;
                            iov[iov_cnt].iov_len = plen_arr[i];
                            ++iov_cnt;
                            total_plain += plen_arr[i];
                        }
                    }
                    if (iov_cnt > 0) {
                        add_uplink(total_plain);
                        if (!writev_or_buffer(target_fd_, target_tx_pending_,
                                              iov, iov_cnt)) {
                            teardown(shard);
                            return;
                        }
                    }
                    if (!target_tx_pending_.empty()) break;
                }
                if (head >= tail) {
                    head = 0;
                    tail = 0;
                }
                if (only_buffered || !recv_filled_buf || !target_tx_pending_.empty()) break;
                if (round == 3) hit_round_cap = true;
                continue;
            }

            // Vision can switch record modes at a block boundary.
            bool made_progress = false;
            while (!closed && !outer_read_direct_ && !outer_read_xor_only_ &&
                   vision_ && !vision_->unpad_finished()) {
                const size_t avail = tail - head;
                if (avail < 5) break;
                uint8_t* rec = wbuf.data() + head;
                size_t rlen = 0;
                if (!enc::decode_header_checked(rec, rlen)) {
                    teardown(shard);
                    return;
                }
                if (avail < 5 + rlen) break;
                head += 5 + rlen;
                made_progress = true;
                size_t plen = 0;
                if (!reader->open_inplace(rec, 5 + rlen, plen)) {
                    teardown(shard);
                    return;
                }
                if (plen == 0) continue;
                bool switch_read = false;
                vision_->push_wire(rec + 5, plen, switch_read);
                uint8_t* scratch = shard.scratch_buf();
                while (vision_->has_plain()) {
                    size_t n = vision_->pop_plain(scratch, 65536);
                    if (n == 0) break;
                    add_uplink(n);
                    if (!send_or_buffer(target_fd_, target_tx_pending_, scratch, n)) {
                        teardown(shard);
                        return;
                    }
                }
                if (switch_read) {
                    if (is_enc_random()) outer_read_xor_only_ = true;
                    else outer_read_direct_ = true;
                    if (head < tail) {
                        const size_t rem_raw = tail - head;
                        add_uplink(rem_raw);
                        if (!send_or_buffer(target_fd_, target_tx_pending_,
                                            wbuf.data() + head, rem_raw)) {
                            teardown(shard);
                            return;
                        }
                    }
                    head = 0;
                    tail = 0;
                    wbuf.release();
                    break;
                }
            }
            maybe_retire_vision_buffers();
            if (head < tail && !outer_read_direct_ && !outer_read_xor_only_ &&
                (!vision_ || vision_->unpad_finished()) &&
                target_tx_pending_.empty()) {
                continue;
            }
            if (head >= tail) {
                head = 0;
                tail = 0;
            }
            if (only_buffered || !made_progress || !target_tx_pending_.empty()) break;
            if (round == 3) hit_round_cap = true;
            continue;
        }

        auto* reader = engine_->app_reader();

        // After Vision padding, up to 16 complete records can share a writev.
        if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
            bool tried_tail_coalesce = false;
            for (;;) {
                uint8_t* rec_ptrs[16];
                size_t rec_lens[16];
                size_t batch_cnt = 0;
                size_t scan = head;

                while (batch_cnt < 16) {
                    const size_t avail = tail - scan;
                    if (avail < 5) {
                        if (!only_buffered && recv_filled_buf &&
                            !tried_tail_coalesce && !client_eof_ && avail > 0 &&
                            (wbuf.capacity() - tail) >= 16648) {
                            tried_tail_coalesce = true;
                            ssize_t r = ::recv(client_fd_, wbuf.data() + tail,
                                               wbuf.capacity() - tail,
                                               MSG_DONTWAIT);
                            if (r > 0) {
                                tail += static_cast<size_t>(r);
                                continue;
                            }
                            if (r == 0) client_eof_ = true;
                        }
                        break;
                    }
                    uint8_t* rec = wbuf.data() + scan;
                    if (rec[0] != kRecordApplicationData || rec[1] != 0x03 ||
                        rec[2] != 0x03) {
                        if (batch_cnt == 0) {
                            teardown(shard);
                            return;
                        }
                        break;
                    }
                    const size_t rlen = (size_t(rec[3]) << 8) | rec[4];
                    if (rlen == 0 || rlen > 16640) {
                        if (batch_cnt == 0) {
                            teardown(shard);
                            return;
                        }
                        break;
                    }
                    if (avail < 5 + rlen) {
                        if (!only_buffered && recv_filled_buf &&
                            !tried_tail_coalesce && !client_eof_ &&
                            (wbuf.capacity() - tail) >= (5 + rlen - avail)) {
                            tried_tail_coalesce = true;
                            ssize_t r = ::recv(client_fd_, wbuf.data() + tail,
                                               wbuf.capacity() - tail,
                                               MSG_DONTWAIT);
                            if (r > 0) {
                                tail += static_cast<size_t>(r);
                                continue;
                            }
                            if (r == 0) client_eof_ = true;
                        }
                        break;
                    }
                    rec_ptrs[batch_cnt] = rec;
                    rec_lens[batch_cnt] = 5 + rlen;
                    scan += 5 + rlen;
                    ++batch_cnt;
                }

                if (batch_cnt == 0) break;
                head = scan;

                const uint64_t base_seq =
                    reader->claim_read_sequences(batch_cnt);
                bool ok_arr[16]{};
                uint8_t ct_arr[16]{};
                size_t plen_arr[16]{};
                ParallelCryptoPool::instance().try_parallel_for(
                    batch_cnt, kParallelBatchMinRecords,
                    [&](size_t b, size_t e) noexcept {
                        for (size_t i = b; i < e; ++i) {
                            ok_arr[i] = reader->open_inplace_at_seq(
                                base_seq + i, rec_ptrs[i], rec_lens[i],
                                ct_arr[i], plen_arr[i]);
                        }
                    });

                struct iovec iov[16];
                int iov_cnt = 0;
                size_t total_plain = 0;
                bool saw_alert = false;
                for (size_t i = 0; i < batch_cnt; ++i) {
                    if (!ok_arr[i]) {
                        teardown(shard);
                        return;
                    }
                    const uint8_t ct = ct_arr[i];
                    const size_t plen = plen_arr[i];
                    if (ct == kRecordApplicationData) [[likely]] {
                        if (plen == 0) {
                            if (++engine_->useless_records() >
                                kMaxUselessRecords) {
                                teardown(shard);
                                return;
                            }
                            continue;
                        }
                        engine_->useless_records() = 0;
                        iov[iov_cnt].iov_base = rec_ptrs[i] + 5;
                        iov[iov_cnt].iov_len = plen;
                        ++iov_cnt;
                        total_plain += plen;
                        continue;
                    }
                    if (ct == kRecordAlert) {
                        engine_->set_peer_closed(true);
                        client_eof_ = true;
                        saw_alert = true;
                        break;
                    }
                    if (ct == kRecordHandshake && plen > 0 &&
                        rec_ptrs[i][5] == kHsNewSessionTicket) {
                        continue;
                    }
                    teardown(shard);
                    return;
                }

                if (iov_cnt > 0) {
                    add_uplink(total_plain);
                    if (!writev_or_buffer(target_fd_, target_tx_pending_,
                                          iov, iov_cnt)) {
                        teardown(shard);
                        return;
                    }
                }
                if (saw_alert || !target_tx_pending_.empty()) break;
            }

            if (head >= tail) {
                head = 0;
                tail = 0;
            }
            if (only_buffered || !recv_filled_buf || !target_tx_pending_.empty()) break;
            if (round == 3) hit_round_cap = true;
            continue;
        }

        // Process one outer record at a time until Vision decides whether the
        // next bytes still use outer record framing.
        bool made_progress = false;
        while (!closed && !outer_read_direct_ && vision_ &&
               !vision_->unpad_finished()) {
            const size_t avail = tail - head;
            if (avail < 5) break;
            uint8_t* rec = wbuf.data() + head;
            if (rec[0] != kRecordApplicationData || rec[1] != 0x03 || rec[2] != 0x03) {
                teardown(shard);
                return;
            }
            const size_t rlen = (size_t(rec[3]) << 8) | rec[4];
            if (rlen == 0 || rlen > 16640) {
                teardown(shard);
                return;
            }
            if (avail < 5 + rlen) break;
            head += 5 + rlen;
            made_progress = true;

            uint8_t ct = 0;
            size_t plen = 0;
            if (!reader->open_inplace(rec, 5 + rlen, ct, plen)) {
                teardown(shard);
                return;
            }
            if (ct == kRecordAlert) {
                engine_->set_peer_closed(true);
                client_eof_ = true;
                break;
            }
            if (ct == kRecordHandshake && plen > 0 && rec[5] == kHsNewSessionTicket) {
                continue;
            }
            if (ct != kRecordApplicationData) {
                teardown(shard);
                return;
            }
            if (plen == 0) {
                if (++engine_->useless_records() > kMaxUselessRecords) {
                    teardown(shard);
                    return;
                }
                continue;
            }
            engine_->useless_records() = 0;

            bool switch_read = false;
            vision_->push_wire(rec + 5, plen, switch_read);
            uint8_t* scratch = shard.scratch_buf();
            while (vision_->has_plain()) {
                size_t n = vision_->pop_plain(scratch, 65536);
                if (n == 0) break;
                add_uplink(n);
                if (!send_or_buffer(target_fd_, target_tx_pending_, scratch, n)) {
                    teardown(shard);
                    return;
                }
            }
            if (switch_read) {
                outer_read_direct_ = true;
                // After a direct switch, the unread tail belongs to inner TLS.
                if (head < tail) {
                    const size_t rem_raw = tail - head;
                    add_uplink(rem_raw);
                    if (!send_or_buffer(target_fd_, target_tx_pending_,
                                        wbuf.data() + head, rem_raw)) {
                        teardown(shard);
                        return;
                    }
                }
                head = 0;
                tail = 0;
                wbuf.release();
                break;
            }
        }
        maybe_retire_vision_buffers();
        if (head < tail && !outer_read_direct_ &&
            (!vision_ || vision_->unpad_finished()) &&
            target_tx_pending_.empty()) {
            // After kCommandEnd the remaining outer records may already be buffered.
            // Waiting for a fresh read event could stall the connection.
            continue;
        }
        if (head >= tail) {
            head = 0;
            tail = 0;
        }
        if (only_buffered || !made_progress || !target_tx_pending_.empty()) break;
        if (round == 3) hit_round_cap = true;
    }
    if (hit_round_cap && !closed && !client_eof_ &&
        target_tx_pending_.size() < kMaxPendingBytes) {
        shard.requeue_read(client_fd_);
    }
}

}  // namespace kerlico::vless_detail
