// SPDX-License-Identifier: MIT
#pragma once
#include <array>
#include <cstdint>
#include <span>

namespace veil_media {
// One shared encoder replays each peer's NACK to the entire room. Coalesce
// overlapping repairs only after every current channel accepted a retry.
// Call under the membership lock. A slot collision merely allows an extra send.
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
    return key && key == slot.key && now >= slot.at && now - slot.at < 150'000;
  }

  void Record(uint64_t key, int64_t now) {
    slots_[key % slots_.size()] = {key, now};
  }

 private:
  struct Entry { uint64_t key; int64_t at; };
  std::array<Entry, 64> slots_{};
};

// Video worker, one instance per receive stream. Request a refresh only
// when fresh payload keeps arriving without producing a rendered frame.
class GroupVideoRecovery {
 public:
  bool Observe(int64_t now_us, uint64_t bytes, uint64_t frames) {
    const bool fresh = bytes > bytes_;
    const bool reset = bytes_ == 0 || bytes < bytes_ || frames != frames_ || now_us < since_;
    bytes_ = bytes;
    frames_ = frames;
    if (reset || since_ < 0) {
      since_ = now_us;
      if (reset) attempts_ = 0;
      return false;
    }
    // A one-fps source can be sampled several times between packets.
    // Silence must neither request a keyframe nor erase stall/backoff state.
    if (!fresh) return false;
    if (attempts_ >= 3 || now_us - since_ < (3'000'000LL << attempts_))
      return false;
    since_ = now_us;
    ++attempts_;
    return true;
  }
 private:
  int64_t since_ = -1;
  uint64_t bytes_ = 0, frames_ = 0;
  unsigned attempts_ = 0;
};
}  // namespace veil_media
