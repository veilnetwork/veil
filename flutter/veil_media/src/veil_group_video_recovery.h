// SPDX-License-Identifier: MIT
#pragma once
#include <algorithm>
#include <array>
#include <map>
#include <mutex>
#include <vector>
#include <cstdint>
#include <span>

namespace veil_media {
// Per-listener retry history, keyed by RTP timestamp and sequence number.
// A slot collision merely allows an extra send.
class GroupVideoRetries {
 public:
  static uint64_t Key(std::span<const uint8_t> packet, bool original) {
    if (original || packet.size() < 12 || (packet[1] & 0x7f) != 96) return 0;
    uint64_t key = 1;
    for (int i = 4; i < 8; ++i) key = (key << 8) | packet[i];
    return (key << 16) | (packet[2] << 8) | packet[3];
  }

  bool Recent(uint64_t key, int64_t now) const {
    const auto& slot = slots_[key % slots_.size()];
    return key && key == slot.key && now >= slot.at && (now - slot.at < 150'000 ||
        (slot.attempts >= 3 && now - slot.at < 1'000'000));
  }

  void Record(uint64_t key, int64_t now) {
    // A sparse sender can keep the same packet in WebRTC's history
    // for several seconds. Bound repair bursts within its NACK horizon.
    auto& slot = slots_[key % slots_.size()];
    const bool repeat = slot.key == key && now >= slot.at && now - slot.at < 1'000'000;
    slot = {key, now, repeat ? std::min(3u, slot.attempts + 1) : 1u};
  }

 private:
  struct Entry { uint64_t key; int64_t at; unsigned attempts; };
  std::array<Entry, 128> slots_{};
};

// A shared encoder receives NACKs from several authenticated channels, but
// its retransmit callback only carries the RTP packet. Match it to recent
// requests before fanout. Store only bounded sequence metadata per local channel.
class GroupVideoNacks {
 public:
  void Add(uint64_t channel) {
    std::lock_guard lock(mu_);
    listeners_.try_emplace(channel);
  }
  void Remove(uint64_t channel) {
    std::lock_guard lock(mu_);
    listeners_.erase(channel);
  }
  void Request(uint64_t channel, std::span<const uint16_t> ids, int64_t now) {
    std::lock_guard lock(mu_);
    auto it = listeners_.find(channel);
    if (it == listeners_.end()) return;
    auto& requests = it->second.requests;
    for (auto id : ids) requests[id % requests.size()] = {id, now, true};
  }
  void Select(std::vector<uint64_t>& channels, uint64_t key, int64_t now) {
    std::lock_guard lock(mu_);
    const uint16_t seq = static_cast<uint16_t>(key);
    auto requested = [&](uint64_t channel) {
      auto it = listeners_.find(channel);
      if (it == listeners_.end()) return false;
      const auto& requests = it->second.requests;
      const auto& r = requests[seq % requests.size()];
      return r.at > 0 && r.seq == seq && now >= r.at && now - r.at < 1'000'000;
    };
    // Retain compatibility for uncorrelated encoder probes and slot collisions.
    const bool targeted = std::any_of(channels.begin(), channels.end(), requested);
    std::erase_if(channels, [&](uint64_t channel) {
      auto it = listeners_.find(channel);
      if (it == listeners_.end()) return true;
      const auto& requests = it->second.requests;
      return (targeted && (!requested(channel) || !requests[seq % requests.size()].pending)) ||
             it->second.retries.Recent(key, now);
    });
  }
  void Accepted(uint64_t channel, uint64_t key, int64_t now) {
    std::lock_guard lock(mu_);
    auto it = listeners_.find(channel);
    if (it == listeners_.end()) return;
    it->second.retries.Record(key, now);
    auto& requests = it->second.requests;
    const auto seq = static_cast<uint16_t>(key);
    auto& req = requests[seq % requests.size()];
    if (req.seq == seq && req.at <= now) req.pending = false;
  }
 private:
  struct Listener {
    struct RequestTime { uint16_t seq; int64_t at; bool pending; };
    std::array<RequestTime, 128> requests{};
    GroupVideoRetries retries;
  };
  std::mutex mu_;
  std::map<uint64_t, Listener> listeners_;
};

// Video worker, one instance per receive stream. Request a refresh only
// when fresh payload keeps arriving without producing a rendered frame.
class GroupVideoRecovery {
 public:
  bool Observe(int64_t now_us, uint64_t bytes, uint64_t frames, uint32_t nacks = 0) {
    const bool fresh = bytes > bytes_;
    const bool reset = bytes_ == 0 || bytes < bytes_ || frames != frames_ || now_us < since_;
    const bool lost = nacks > nacks_;
    nacks_ = nacks;
    bytes_ = bytes;
    frames_ = frames;
    if (reset || since_ < 0) {
      repair_pending_ = false;
      since_ = now_us;
      if (reset) attempts_ = 0;
      return false;
    }
    repair_pending_ |= lost;
    // A one-fps source can be sampled several times between packets.
    // Silence must neither request a keyframe nor erase stall/backoff state.
    if (!fresh) return false;
    // Give NACK a full history window plus scheduling slack. If incoming
    // payload still cannot be decoded, request a new prediction chain.
    // Keep the normal sparse-stream delay and subsequent PLI backoff.
    const int64_t delay = attempts_ == 0 && repair_pending_ ? 1'500'000LL
                                                           : (3'000'000LL << attempts_);
    if (attempts_ >= 3 || now_us - since_ < delay)
      return false;
    since_ = now_us;
    ++attempts_;
    return true;
  }
 private:
  int64_t since_ = -1;
  uint64_t bytes_ = 0, frames_ = 0;
  unsigned attempts_ = 0;
  uint32_t nacks_ = 0;
  bool repair_pending_ = false;
};
}  // namespace veil_media
