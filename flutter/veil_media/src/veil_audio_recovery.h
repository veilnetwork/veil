// SPDX-License-Identifier: MIT
#ifndef VEIL_AUDIO_RECOVERY_H_
#define VEIL_AUDIO_RECOVERY_H_
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <optional>

namespace veil_media {
struct AudioRecoverySample {
  bool known = false;
  uint64_t origin = 0;
  uint64_t discarded_ms = 0;
  int64_t last_discard_us = 0;
};

struct AudioRtpLagSample {
  int age_ms = -1;
  int arrival_excess_ms = -1;

  // A group has one encoder for every recipient. A single sender clock
  // drifting relative to an arrival floor must not freeze the whole room.
  // Keep the measured queue and excess accumulated *after* NetEq input.
  // Without an aligned breakdown retain the conservative full estimate.
  uint32_t GroupQueueMs(uint32_t buffered_ms) const {
    const int upstream = arrival_excess_ms >= 0 && arrival_excess_ms <= age_ms
        ? arrival_excess_ms : 0;
    return age_ms > upstream
        ? std::max(buffered_ms, static_cast<uint32_t>(age_ms - upstream))
        : buffered_ms;
  }
};

// One writer: this NetEq's render callback. No allocation or registry lock is
// taken while dropping decoded speech. Publish time before the counter so an
// acquiring reader never sees a new count with an older event timestamp.
class StreamAudioRecovery {
 public:
  explicit StreamAudioRecovery(uint64_t origin) : origin_(origin) {}
  void Record(uint64_t ms, int64_t now_us) {
    if (!ms || now_us <= 0) return;
    last_discard_us_.store(now_us, std::memory_order_relaxed);
    discarded_ms_.fetch_add(ms, std::memory_order_release);
  }
  AudioRecoverySample Snapshot() const {
    const auto ms = discarded_ms_.load(std::memory_order_acquire);
    return {true, origin_, ms,
            last_discard_us_.load(std::memory_order_relaxed)};
  }
  // One packed atomic snapshot: readers cannot pair an old lag with a newer
  // render time. Only actual normal speech publishes a known sample.
  void SetLag(std::optional<int> lag_ms, int64_t now_us,
              int arrival_excess_ms = -1) {
    const uint64_t at_ms = now_us > 0 ? static_cast<uint64_t>(now_us / 1000) : 0;
    const uint64_t packed = lag_ms && *lag_ms >= 0 && *lag_ms <= 60000 &&
        at_ms > 0 && at_ms < (uint64_t{1} << 48)
        ? (at_ms << 16) | static_cast<uint64_t>(*lag_ms) : 0;
    const uint64_t breakdown = packed && arrival_excess_ms >= 0 &&
            arrival_excess_ms <= *lag_ms
        ? (uint64_t{static_cast<uint32_t>(at_ms)} << 32) |
            (uint64_t{static_cast<uint16_t>(*lag_ms)} << 16) |
            static_cast<uint16_t>(arrival_excess_ms + 1)
        : 0;
    arrival_.store(breakdown, std::memory_order_relaxed);
    lag_.store(packed, std::memory_order_release);
  }
  AudioRtpLagSample Lag(int64_t now_us) const {
    const auto packed = lag_.load(std::memory_order_acquire);
    const auto sampled_ms = packed >> 16;
    const int64_t sampled_us = static_cast<int64_t>(sampled_ms) * 1000;
    if (!sampled_us || sampled_us > now_us || now_us - sampled_us > 3'000'000)
      return {};
    AudioRtpLagSample sample{static_cast<int>(packed & 0xffff), -1};
    const auto arrival = arrival_.load(std::memory_order_relaxed);
    // The full publication time still gates the age. A concurrent write may
    // expose a newer breakdown, so accept it only for this age and millisecond.
    const uint64_t tag = (uint64_t{static_cast<uint32_t>(sampled_ms)} << 16) |
                         static_cast<uint16_t>(sample.age_ms);
    if ((arrival >> 16) == tag) {
      sample.arrival_excess_ms = static_cast<int>(arrival & 0xffff) - 1;
    }
    return sample;
  }

 private:
  const uint64_t origin_;
  std::atomic<uint64_t> discarded_ms_{0};
  std::atomic<int64_t> last_discard_us_{0};
  std::atomic<uint64_t> lag_{0};
  std::atomic<uint64_t> arrival_{0};
};

// A call's configured receive streams, keyed after their first accepted RTP
// packet. Weak ownership retires counters with the actual decoder. Recreated
// receivers get a new origin; one participant never inherits another's loss.
class AudioRecoveryRegistry {
 public:
  std::shared_ptr<StreamAudioRecovery> NewStream() {
    // A call may recreate its engine/registry without restarting the process.
    // Reusing origin=1 would alias the previous decoder's discarded counter.
    static std::atomic<uint64_t> next_origin{1};
    return std::make_shared<StreamAudioRecovery>(next_origin.fetch_add(1));
  }
  void Attach(uint32_t ssrc,
              const std::shared_ptr<StreamAudioRecovery>& stream) {
    std::lock_guard lock(mutex_);
    for (auto it = streams_.begin(); it != streams_.end();) {
      if (it->second.expired())
        it = streams_.erase(it);
      else
        ++it;
    }
    if (ssrc && (streams_.contains(ssrc) || streams_.size() < 128))
      streams_[ssrc] = stream;
  }
  AudioRecoverySample Snapshot(uint32_t ssrc) const {
    std::shared_ptr<StreamAudioRecovery> stream;
    {
      std::lock_guard lock(mutex_);
      const auto it = streams_.find(ssrc);
      if (it != streams_.end()) stream = it->second.lock();
    }
    return stream ? stream->Snapshot() : AudioRecoverySample{};
  }
  AudioRtpLagSample Lag(uint32_t ssrc, int64_t now_us) const {
    std::shared_ptr<StreamAudioRecovery> stream;
    {
      std::lock_guard lock(mutex_);
      const auto it = streams_.find(ssrc);
      if (it != streams_.end()) stream = it->second.lock();
    }
    return stream ? stream->Lag(now_us) : AudioRtpLagSample{};
  }

 private:
  mutable std::mutex mutex_;
  std::unordered_map<uint32_t, std::weak_ptr<StreamAudioRecovery>> streams_;
};
}  // namespace veil_media
#endif
