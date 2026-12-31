#include "tcp_relay.hpp"
#include "kerlico/core/parallel_crypto.hpp"
#include "vless.hpp"

namespace kerlico::vless_detail {

// A receive callback returns false while its provided buffer is retained by
// the send queue. The completion path returns the slot to the shard.
bool VlessTcpReactorSession::enqueue_client_pbuf_send(vl::VlessRelayShard& shard, uint16_t bid,
                                                      uint8_t* ptr, uint32_t len,
                                                      bool needs_seal) noexcept {
    if (client_tx_pending_.empty() &&
        client_pbuf_q_.size() < vl::VlessRelayShard::kMaxSendOpIovs) {
        client_pbuf_q_.push_back(QueuedPbufTx{bid, ptr, len, needs_seal});
        if (!client_send_inflight_) {
            if (client_pbuf_q_.size() >= vl::VlessRelayShard::kMaxSendOpIovs) {
                kick_client_tx(shard);
            } else if (client_pbuf_q_.size() == 1) {
                // Delay the first queued entry until the batch ends so ready slots
                // can share one sendmsg.
                shard.schedule_tick_flush(this, &on_tick_flush_trampoline);
            }
        }
        return false;  // bid held in wave queue
    }
    if (needs_seal) {
        if (enc_engine_) {
            auto* writer = enc_engine_->app_writer();
            if (!writer) {
                teardown(shard);
                return true;
            }
            const size_t w = writer->seal_inplace(ptr - 5, len);
            if (w == 0) {
                teardown(shard);
                return true;
            }
            enc_tx_xor(ptr - 5, w);
            client_tx_pending_.append(ptr - 5, w);
        } else {
            auto* writer = engine_ ? engine_->app_writer() : nullptr;
            if (!writer) {
                teardown(shard);
                return true;
            }
            const size_t w =
                writer->seal_inplace(ptr - 5, kRecordApplicationData, len, 0);
            if (w == 0) {
                teardown(shard);
                return true;
            }
            client_tx_pending_.append(ptr - 5, w);
        }
    } else {
        client_tx_pending_.append(ptr, len);
    }
    // A previous write hit EAGAIN. Let POLLOUT drain the ring instead of
    // retrying the same blocked socket on every remaining CQE.
    return true;  // copied to pending ring, recycle bid now
}

bool VlessTcpReactorSession::enqueue_target_pbuf_send(vl::VlessRelayShard& shard, uint16_t bid,
                                                      uint8_t* ptr, uint32_t len) noexcept {
    if (target_tx_pending_.empty() &&
        target_pbuf_q_.size() < vl::VlessRelayShard::kMaxSendOpIovs) {
        target_pbuf_q_.push_back(QueuedPbufTx{bid, ptr, len, false});
        if (!target_send_inflight_) {
            if (target_pbuf_q_.size() >= vl::VlessRelayShard::kMaxSendOpIovs) {
                kick_target_tx(shard);
            } else {
                shard.schedule_tick_flush(this, &on_tick_flush_trampoline);
            }
        }
        return false;
    }
    target_tx_pending_.append(ptr, len);
    kick_target_tx(shard);
    return true;
}

void VlessTcpReactorSession::kick_client_tx(vl::VlessRelayShard& shard) noexcept {
    if (closed || client_send_inflight_) return;
    if (!client_pbuf_q_.empty()) {
        const size_t cnt = client_pbuf_q_.size();
        struct iovec iovs[vl::VlessRelayShard::kMaxSendOpIovs];
        uint16_t bids[vl::VlessRelayShard::kMaxSendOpIovs];
        size_t seal_indices[vl::VlessRelayShard::kMaxSendOpIovs];
        size_t seal_cnt = 0;
        for (size_t i = 0; i < cnt; ++i) {
            bids[i] = client_pbuf_q_[i].bid;
            if (client_pbuf_q_[i].needs_seal) {
                seal_indices[seal_cnt++] = i;
            } else {
                iovs[i].iov_base = client_pbuf_q_[i].ptr;
                iovs[i].iov_len = client_pbuf_q_[i].len;
            }
        }

        bool seal_ok = true;
        if (seal_cnt > 0) {
            if (enc_engine_) {
                auto* writer = enc_engine_->app_writer();
                if (!writer) {
                    seal_ok = false;
                } else if (writer->can_parallel_claim(seal_cnt)) {
                    const uint64_t base_seq =
                        writer->claim_sequences(seal_cnt);
                    std::atomic<bool> ok_flag{true};
                    ParallelCryptoPool::instance().try_parallel_for(
                        seal_cnt, kParallelBatchMinRecords,
                        [&](size_t b, size_t e) noexcept {
                            for (size_t s = b; s < e; ++s) {
                                const size_t qidx = seal_indices[s];
                                uint8_t* rec_ptr = client_pbuf_q_[qidx].ptr - 5;
                                const size_t plen = client_pbuf_q_[qidx].len;
                                const size_t w = writer->seal_inplace_at_seq(
                                    base_seq + s, rec_ptr, plen);
                                if (w == 0) {
                                    ok_flag.store(false,
                                                  std::memory_order_relaxed);
                                } else {
                                    iovs[qidx].iov_base = rec_ptr;
                                    iovs[qidx].iov_len = w;
                                }
                            }
                        });
                    seal_ok = ok_flag.load(std::memory_order_relaxed);
                    if (seal_ok && is_enc_random()) {
                        for (size_t s = 0; s < seal_cnt; ++s) {
                            const size_t qidx = seal_indices[s];
                            enc_tx_xor(static_cast<uint8_t*>(iovs[qidx].iov_base),
                                       iovs[qidx].iov_len);
                        }
                    }
                } else {
                    for (size_t s = 0; s < seal_cnt; ++s) {
                        const size_t qidx = seal_indices[s];
                        uint8_t* rec_ptr = client_pbuf_q_[qidx].ptr - 5;
                        const size_t plen = client_pbuf_q_[qidx].len;
                        const size_t w = writer->seal_inplace(rec_ptr, plen);
                        if (w == 0) {
                            seal_ok = false;
                            break;
                        }
                        enc_tx_xor(rec_ptr, w);
                        iovs[qidx].iov_base = rec_ptr;
                        iovs[qidx].iov_len = w;
                    }
                }
            } else {
                auto* writer = engine_ ? engine_->app_writer() : nullptr;
                if (!writer) {
                    seal_ok = false;
                } else {
                    const uint64_t base_seq =
                        writer->claim_write_sequences(seal_cnt);
                    std::atomic<bool> ok_flag{true};
                    ParallelCryptoPool::instance().try_parallel_for(
                        seal_cnt, kParallelBatchMinRecords,
                        [&](size_t b, size_t e) noexcept {
                            for (size_t s = b; s < e; ++s) {
                                const size_t qidx = seal_indices[s];
                                uint8_t* rec_ptr = client_pbuf_q_[qidx].ptr - 5;
                                const size_t plen = client_pbuf_q_[qidx].len;
                                const size_t w = writer->seal_inplace_at_seq(
                                    base_seq + s, rec_ptr,
                                    kRecordApplicationData, plen, 0);
                                if (w == 0) {
                                    ok_flag.store(false,
                                                  std::memory_order_relaxed);
                                } else {
                                    iovs[qidx].iov_base = rec_ptr;
                                    iovs[qidx].iov_len = w;
                                }
                            }
                        });
                    seal_ok = ok_flag.load(std::memory_order_relaxed);
                }
            }
        }
        client_pbuf_q_.clear();
        if (!seal_ok) {
            for (size_t i = 0; i < cnt; ++i) shard.recycle_pbuf(bids[i]);
            teardown(shard);
            return;
        }
        const bool ok = sendmsg_iov_or_buffer(
            client_fd_, client_tx_pending_, iovs, cnt);
        for (size_t i = 0; i < cnt; ++i) {
            shard.recycle_pbuf(bids[i]);
        }
        if (!ok) teardown(shard);
        return;
    }
    if (!client_tx_pending_.empty()) {
        if (!flush_ring(client_fd_, client_tx_pending_)) {
            teardown(shard);
            return;
        }
    }
}

void VlessTcpReactorSession::kick_target_tx(vl::VlessRelayShard& shard) noexcept {
    if (closed || target_send_inflight_) return;
    if (!target_pbuf_q_.empty()) {
        const size_t cnt = target_pbuf_q_.size();
        struct iovec iovs[vl::VlessRelayShard::kMaxSendOpIovs];
        uint16_t bids[vl::VlessRelayShard::kMaxSendOpIovs];
        for (size_t i = 0; i < cnt; ++i) {
            iovs[i].iov_base = const_cast<uint8_t*>(target_pbuf_q_[i].ptr);
            iovs[i].iov_len = target_pbuf_q_[i].len;
            bids[i] = target_pbuf_q_[i].bid;
        }
        target_pbuf_q_.clear();
        const bool ok = sendmsg_iov_or_buffer(
            target_fd_, target_tx_pending_, iovs, cnt);
        for (size_t i = 0; i < cnt; ++i) {
            shard.recycle_pbuf(bids[i]);
        }
        if (!ok) {
            teardown(shard);
            return;
        }
    }
    if (!target_tx_pending_.empty()) {
        if (!flush_ring(target_fd_, target_tx_pending_)) {
            teardown(shard);
            return;
        }
    }
}

bool VlessTcpReactorSession::seal_prefix_to_client_proactor(vl::VlessRelayShard& shard,
                                                            const uint8_t* prefix, size_t prefix_len,
                                                            const uint8_t* payload,
                                                            size_t length) noexcept {
    if (!client_pbuf_q_.empty()) {
        kick_client_tx(shard);
        if (closed) return false;
    }
    size_t written = 0;
    if (!seal_prefix_to_scratch(prefix, prefix_len, payload, length, written)) {
        return false;
    }
    client_tx_pending_.append(write_scratch_ref().data(), written);
    kick_client_tx(shard);
    return !closed;
}

void VlessTcpReactorSession::pump_uplink_wire_buf_proactor(vl::VlessRelayShard& shard,
                                                           int64_t now_ms) noexcept {
    if (enc_engine_) {
        auto* reader = enc_engine_->app_reader();
        if (!reader || enc_engine_->peer_closed()) {
            client_eof_ = true;
            return;
        }
        auto& wbuf = enc_engine_->client_wire_buf();
        size_t& head = enc_engine_->client_wire_head();
        size_t& tail = enc_engine_->client_wire_tail();
        if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
            while (head < tail && !closed && !client_eof_) {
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
                size_t plen = 0;
                if (!reader->open_inplace(rec, 5 + rlen, plen)) {
                    teardown(shard);
                    return;
                }
                if (plen > 0) {
                    add_uplink(plen);
                    target_tx_pending_.append(rec + 5, plen);
                }
            }
            if (head >= tail) {
                head = 0;
                tail = 0;
            }
            if (!closed && !target_tx_pending_.empty()) kick_target_tx(shard);
            return;
        }
        while (head < tail && !closed && !client_eof_ && vision_ &&
               !vision_->unpad_finished()) {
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
                target_tx_pending_.append(scratch, n);
            }
            if (switch_read) {
                const bool xor_only = is_enc_random();
                if (xor_only) outer_read_xor_only_ = true;
                else outer_read_direct_ = true;
                if (head < tail) {
                    const size_t rem_raw = tail - head;
                    add_uplink(rem_raw);
                    target_tx_pending_.append(wbuf.data() + head, rem_raw);
                }
                head = 0;
                tail = 0;
                wbuf.release();
                if (!xor_only) {
                    shard.set_proactor_recv_mode(client_fd_,
                                                 /*enable_proactor=*/false,
                                                 /*want_recv=*/true);
                }
                break;
            }
        }
        maybe_retire_vision_buffers();
        if (!closed && head < tail && !outer_read_direct_ &&
            !outer_read_xor_only_ && (!vision_ || vision_->unpad_finished())) {
            pump_uplink_wire_buf_proactor(shard, now_ms);
            return;
        }
        if (head >= tail) {
            head = 0;
            tail = 0;
        }
        if (!closed && !target_tx_pending_.empty()) kick_target_tx(shard);
        return;
    }
    auto* reader = engine_->app_reader();
    if (!reader || engine_->peer_closed()) {
        client_eof_ = true;
        return;
    }
    auto& wbuf = engine_->client_wire_buf();
    size_t& head = engine_->client_wire_head();
    size_t& tail = engine_->client_wire_tail();

    if (!use_vision_ || !vision_ || vision_->unpad_finished()) {
        while (head < tail && !closed && !client_eof_) {
            const size_t avail = tail - head;
            if (avail < 5) break;
            uint8_t* rec = wbuf.data() + head;
            if (rec[0] != kRecordApplicationData || rec[1] != 0x03 ||
                rec[2] != 0x03) {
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
            uint8_t ct = 0;
            size_t plen = 0;
            if (!reader->open_inplace(rec, 5 + rlen, ct, plen)) {
                teardown(shard);
                return;
            }
            if (ct == kRecordApplicationData) [[likely]] {
                if (plen == 0) {
                    if (++engine_->useless_records() > kMaxUselessRecords) {
                        teardown(shard);
                        return;
                    }
                    continue;
                }
                engine_->useless_records() = 0;
                add_uplink(plen);
                target_tx_pending_.append(rec + 5, plen);
                continue;
            }
            if (ct == kRecordAlert) {
                engine_->set_peer_closed(true);
                client_eof_ = true;
                break;
            }
            if (ct == kRecordHandshake && plen > 0 &&
                rec[5] == kHsNewSessionTicket) {
                continue;
            }
            teardown(shard);
            return;
        }
        if (head >= tail) {
            head = 0;
            tail = 0;
        }
        if (!closed && !target_tx_pending_.empty()) {
            kick_target_tx(shard);
        }
        return;
    }

    // Vision unpadding mode on wire buffer.
    while (head < tail && !closed && !client_eof_ && vision_ &&
           !vision_->unpad_finished()) {
        const size_t avail = tail - head;
        if (avail < 5) break;
        uint8_t* rec = wbuf.data() + head;
        if (rec[0] != kRecordApplicationData || rec[1] != 0x03 ||
            rec[2] != 0x03) {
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
        if (ct == kRecordHandshake && plen > 0 &&
            rec[5] == kHsNewSessionTicket) {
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
            target_tx_pending_.append(scratch, n);
        }
        if (switch_read) {
            outer_read_direct_ = true;
            if (head < tail) {
                const size_t rem_raw = tail - head;
                add_uplink(rem_raw);
                target_tx_pending_.append(wbuf.data() + head, rem_raw);
            }
            head = 0;
            tail = 0;
            wbuf.release();
            shard.set_proactor_recv_mode(client_fd_, /*enable_proactor=*/false,
                                         /*want_recv=*/true);
            break;
        }
    }
    maybe_retire_vision_buffers();
    if (!closed && head < tail && !outer_read_direct_ &&
        (!vision_ || vision_->unpad_finished())) {
        pump_uplink_wire_buf_proactor(shard, now_ms);
        return;
    }
    if (head >= tail) {
        head = 0;
        tail = 0;
    }
    if (!closed && !target_tx_pending_.empty()) {
        kick_target_tx(shard);
    }
    (void)now_ms;
}

bool VlessTcpReactorSession::on_proactor_recv(int fd, uint8_t* buf_data, int32_t res, uint16_t bid,
                                              int64_t now_ms, vl::VlessRelayShard& shard) noexcept {
    if (closed) return true;
    if (fd == target_fd_) {
        if (res == 0) {
            target_eof_ = true;
            maybe_finish_or_update(shard);
            return true;
        }
        if (res < 0) {
            teardown(shard);
            return true;
        }
        const size_t got = static_cast<size_t>(res);
        last_activity_ms_ = now_ms;
        add_downlink(got);

        if (outer_write_direct_) {
            bool recy = enqueue_client_pbuf_send(shard, bid, buf_data,
                                                 static_cast<uint32_t>(got));
            maybe_finish_or_update(shard);
            return recy;
        }
        if (outer_write_xor_only_) {
            enc_tx_xor(buf_data, got);
            bool recy = enqueue_client_pbuf_send(shard, bid, buf_data,
                                                 static_cast<uint32_t>(got));
            maybe_finish_or_update(shard);
            return recy;
        }

        if (!use_vision_ || !vision_ || !vision_->writer_is_padding()) {
            if (enc_engine_) {
                auto* writer = enc_engine_->app_writer();
                if (!writer) {
                    teardown(shard);
                    return true;
                }
                if (!response_pending_ && !enc_engine_->has_pre_write()) {
                    if (got <= 16384) {
                        bool recy = enqueue_client_pbuf_send(
                            shard, bid, buf_data, static_cast<uint32_t>(got),
                            /*needs_seal=*/true);
                        maybe_finish_or_update(shard);
                        return recy;
                    }
                    if (!client_pbuf_q_.empty()) {
                        kick_client_tx(shard);
                        if (closed) return true;
                    }
                    uint8_t tail_plain[64];
                    const size_t tail_len = got - 16384;
                    std::memcpy(tail_plain, buf_data + 16384, tail_len);
                    const size_t w1 = writer->seal_inplace(buf_data - 5, 16384);
                    if (w1 == 0) {
                        teardown(shard);
                        return true;
                    }
                    enc_tx_xor(buf_data - 5, w1);
                    bool recy = enqueue_client_pbuf_send(
                        shard, bid, buf_data - 5, static_cast<uint32_t>(w1),
                        /*needs_seal=*/false);
                    if (!closed && !seal_prefix_to_client_proactor(
                                       shard, nullptr, 0, tail_plain, tail_len)) {
                        teardown(shard);
                        return recy;
                    }
                    maybe_finish_or_update(shard);
                    return recy;
                }
                if (!client_pbuf_q_.empty()) {
                    kick_client_tx(shard);
                    if (closed) return true;
                }
                const uint8_t kResp[2] = {vl::kVersion, 0};
                const bool need_resp = response_pending_;
                response_pending_ = false;
                if (!seal_prefix_to_client_proactor(
                        shard, need_resp ? kResp : nullptr,
                        need_resp ? 2 : 0, buf_data, got)) {
                    teardown(shard);
                    return true;
                }
                maybe_finish_or_update(shard);
                return true;
            }
            auto* writer = engine_->app_writer();
            if (!writer) {
                teardown(shard);
                return true;
            }
            if (!response_pending_) {
                if (got <= 16384) {
                    bool recy = enqueue_client_pbuf_send(
                        shard, bid, buf_data, static_cast<uint32_t>(got),
                        /*needs_seal=*/true);
                    maybe_finish_or_update(shard);
                    return recy;
                }
                if (!client_pbuf_q_.empty()) {
                    kick_client_tx(shard);
                    if (closed) return true;
                }
                // Rare 16385..16448B read: save <= 64B tail first so
                // seal_inplace's 17B tag doesn't clobber buf_data[16384..got).
                uint8_t tail_plain[64];
                const size_t tail_len = got - 16384;
                std::memcpy(tail_plain, buf_data + 16384, tail_len);
                const size_t w1 = writer->seal_inplace(
                    buf_data - 5, kRecordApplicationData, 16384, 0);
                if (w1 == 0) {
                    teardown(shard);
                    return true;
                }
                bool recy = enqueue_client_pbuf_send(
                    shard, bid, buf_data - 5, static_cast<uint32_t>(w1),
                    /*needs_seal=*/false);
                if (!closed && !seal_prefix_to_client_proactor(
                                   shard, nullptr, 0, tail_plain, tail_len)) {
                    teardown(shard);
                    return recy;
                }
                maybe_finish_or_update(shard);
                return recy;
            }
            if (!client_pbuf_q_.empty()) {
                kick_client_tx(shard);
                if (closed) return true;
            }
            if (got <= 16382) {
                buf_data[-2] = vl::kVersion;
                buf_data[-1] = 0;
                response_pending_ = false;
                const size_t w = writer->seal_inplace(
                    buf_data - 7, kRecordApplicationData, got + 2, 0);
                if (w == 0) {
                    teardown(shard);
                    return true;
                }
                bool recy = enqueue_client_pbuf_send(
                    shard, bid, buf_data - 7, static_cast<uint32_t>(w),
                    /*needs_seal=*/false);
                maybe_finish_or_update(shard);
                return recy;
            }
            const uint8_t kResp[2] = {vl::kVersion, 0};
            response_pending_ = false;
            if (!seal_prefix_to_client_proactor(shard, kResp, 2, buf_data, got)) {
                teardown(shard);
                return true;
            }
            maybe_finish_or_update(shard);
            return true;
        }

        // Initial Vision padding write (zero per-write vector allocation).
        bool switch_write = false;
        const uint8_t kResp[2] = {vl::kVersion, 0};
        const bool need_resp = response_pending_;
        response_pending_ = false;
        auto& vscratch = shard.vision_scratch();
        size_t framed_len = 0;
        const uint8_t* tail_ptr = nullptr;
        size_t tail_len = 0;
        vision_->seal_write_into(buf_data, got, vscratch, framed_len,
                                 tail_ptr, tail_len, switch_write,
                                 need_resp ? kResp : nullptr,
                                 need_resp ? 2 : 0);
        if (!seal_prefix_to_client_proactor(shard, nullptr, 0,
                                            vscratch.data(), framed_len)) {
            teardown(shard);
            return true;
        }
        if (switch_write) {
            if (is_enc_random()) {
                outer_write_xor_only_ = true;
                if (tail_len > 0) {
                    auto& wscr = write_scratch_ref();
                    wscr.ensure_capacity(tail_len);
                    std::memcpy(wscr.data(), tail_ptr, tail_len);
                    enc_tx_xor(wscr.data(), tail_len);
                    client_tx_pending_.append(wscr.data(), tail_len);
                    kick_client_tx(shard);
                }
            } else {
                outer_write_direct_ = true;
                if (tail_len > 0) {
                    client_tx_pending_.append(tail_ptr, tail_len);
                    kick_client_tx(shard);
                }
                shard.set_proactor_recv_mode(target_fd_,
                                             /*enable_proactor=*/false,
                                             /*want_recv=*/true);
            }
        }
        maybe_retire_vision_buffers();
        maybe_finish_or_update(shard);
        return true;
    }

    if (fd == client_fd_) {
        if (res == 0) {
            client_eof_ = true;
            maybe_finish_or_update(shard);
            return true;
        }
        if (res < 0) {
            teardown(shard);
            return true;
        }
        const size_t got = static_cast<size_t>(res);
        last_activity_ms_ = now_ms;

        if (outer_read_direct_) {
            add_uplink(got);
            bool recy = enqueue_target_pbuf_send(shard, bid, buf_data,
                                                 static_cast<uint32_t>(got));
            maybe_finish_or_update(shard);
            return recy;
        }
        if (outer_read_xor_only_) {
            enc_rx_xor(buf_data, got);
            add_uplink(got);
            bool recy = enqueue_target_pbuf_send(shard, bid, buf_data,
                                                 static_cast<uint32_t>(got));
            maybe_finish_or_update(shard);
            return recy;
        }

        if (enc_engine_) {
            enc_rx_xor(buf_data, got);
            auto* reader = enc_engine_->app_reader();
            if (!reader || enc_engine_->peer_closed()) {
                client_eof_ = true;
                maybe_finish_or_update(shard);
                return true;
            }
            auto& wbuf = enc_engine_->client_wire_buf();
            size_t& head = enc_engine_->client_wire_head();
            size_t& tail = enc_engine_->client_wire_tail();
            size_t rlen = 0;
            if ((!use_vision_ || !vision_ || vision_->unpad_finished()) &&
                head == tail && got >= 5 &&
                enc::decode_header_checked(buf_data, rlen) &&
                5 + rlen <= got) {
                const size_t rec_total = 5 + rlen;
                const size_t leftover = got - rec_total;
                if (leftover > 0) {
                    if (wbuf.capacity() < std::max<size_t>(32768, leftover)) {
                        wbuf.ensure_capacity(std::max<size_t>(32768, leftover));
                    }
                    std::memcpy(wbuf.data(), buf_data + rec_total, leftover);
                    head = 0;
                    tail = leftover;
                }
                size_t plen = 0;
                if (!reader->open_inplace(buf_data, rec_total, plen)) {
                    teardown(shard);
                    return true;
                }
                bool recy = true;
                if (plen > 0) {
                    add_uplink(plen);
                    recy = enqueue_target_pbuf_send(
                        shard, bid, buf_data + 5, static_cast<uint32_t>(plen));
                }
                if (!closed && head < tail) {
                    pump_uplink_wire_buf_proactor(shard, now_ms);
                }
                maybe_finish_or_update(shard);
                return recy;
            }
            if (head >= tail) {
                head = 0;
                tail = 0;
            } else if (head > 0 && wbuf.capacity() - tail < got) {
                const size_t avail = tail - head;
                std::memmove(wbuf.data(), wbuf.data() + head, avail);
                head = 0;
                tail = avail;
            }
            if (wbuf.capacity() < tail + got) {
                wbuf.ensure_capacity(std::max<size_t>(128 * 1024, tail + got), tail);
            }
            std::memcpy(wbuf.data() + tail, buf_data, got);
            tail += got;
            pump_uplink_wire_buf_proactor(shard, now_ms);
            maybe_finish_or_update(shard);
            return true;
        }

        auto* reader = engine_->app_reader();
        if (!reader || engine_->peer_closed()) {
            client_eof_ = true;
            maybe_finish_or_update(shard);
            return true;
        }

        auto& wbuf = engine_->client_wire_buf();
        size_t& head = engine_->client_wire_head();
        size_t& tail = engine_->client_wire_tail();

        // Open the leading record in its provided buffer. Preserve any prefix
        // of the next record in wbuf before recycling the slot.
        if ((!use_vision_ || !vision_ || vision_->unpad_finished()) && head == tail &&
            got >= 5 && buf_data[0] == kRecordApplicationData &&
            buf_data[1] == 0x03 && buf_data[2] == 0x03) {
            const size_t rlen = (size_t(buf_data[3]) << 8) | buf_data[4];
            if (rlen > 0 && rlen <= 16640 && 5 + rlen <= got) {
                const size_t rec_total = 5 + rlen;
                const size_t leftover = got - rec_total;
                if (leftover > 0) {
                    if (wbuf.capacity() < std::max<size_t>(32768, leftover)) {
                        wbuf.ensure_capacity(std::max<size_t>(32768, leftover));
                    }
                    std::memcpy(wbuf.data(), buf_data + rec_total, leftover);
                    head = 0;
                    tail = leftover;
                }
                uint8_t ct = 0;
                size_t plen = 0;
                if (!reader->open_inplace(buf_data, rec_total, ct, plen)) {
                    teardown(shard);
                    return true;
                }
                if (ct == kRecordApplicationData) [[likely]] {
                    bool recy = true;
                    if (plen == 0) {
                        if (++engine_->useless_records() > kMaxUselessRecords) {
                            teardown(shard);
                            return true;
                        }
                    } else {
                        engine_->useless_records() = 0;
                        add_uplink(plen);
                        recy = enqueue_target_pbuf_send(
                            shard, bid, buf_data + 5,
                            static_cast<uint32_t>(plen));
                    }
                    if (!closed && head < tail) {
                        pump_uplink_wire_buf_proactor(shard, now_ms);
                    }
                    maybe_finish_or_update(shard);
                    return recy;
                }
                if (ct == kRecordAlert) {
                    engine_->set_peer_closed(true);
                    client_eof_ = true;
                    maybe_finish_or_update(shard);
                    return true;
                }
                if (ct == kRecordHandshake && plen > 0 &&
                    buf_data[5] == kHsNewSessionTicket) {
                    if (!closed && head < tail) {
                        pump_uplink_wire_buf_proactor(shard, now_ms);
                    }
                    maybe_finish_or_update(shard);
                    return true;
                }
                teardown(shard);
                return true;
            }
        }

        // General path: append PBUF chunk to wire_buf and decrypt complete records.
        if (head >= tail) {
            head = 0;
            tail = 0;
        } else if (head > 0 && wbuf.capacity() - tail < got) {
            const size_t avail = tail - head;
            std::memmove(wbuf.data(), wbuf.data() + head, avail);
            head = 0;
            tail = avail;
        }
        if (wbuf.capacity() < tail + got) {
            wbuf.ensure_capacity(std::max<size_t>(128 * 1024, tail + got), tail);
        }
        std::memcpy(wbuf.data() + tail, buf_data, got);
        tail += got;
        pump_uplink_wire_buf_proactor(shard, now_ms);
        maybe_finish_or_update(shard);
        return true;
    }
    return true;
}

void VlessTcpReactorSession::on_proactor_send_done(int fd, int32_t res, int64_t now_ms,
                                                   vl::VlessRelayShard& shard) noexcept {
    if (closed) return;
    if (res < 0) {
        teardown(shard);
        return;
    }
    last_activity_ms_ = now_ms;
    if (fd == client_fd_) {
        client_send_inflight_ = false;
        kick_client_tx(shard);
        if (!closed && outer_write_direct_ && client_tx_idle() &&
            !target_eof_ && !splice_down_inflight_) {
            pump_downlink(shard, now_ms);
        }
    } else if (fd == target_fd_) {
        target_send_inflight_ = false;
        kick_target_tx(shard);
        if (!closed && outer_read_direct_ && target_tx_idle() &&
            !client_eof_ && !splice_up_inflight_) {
            pump_uplink(shard, now_ms, /*only_buffered=*/false);
        }
    }
    maybe_finish_or_update(shard);
}

}  // namespace kerlico::vless_detail
