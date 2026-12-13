// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>

namespace veil_media {
// Video worker, one instance per receive stream. Request a refresh only
// when fresh payload keeps arriving without producing a rendered frame.
class GroupVideoRecovery {
 public:
  bool Observe(int64_t now_us, uint64_t bytes, uint64_t frames) {
    const bool reset = bytes <= bytes_ || frames != frames_ || now_us < since_;
    bytes_ = bytes;
    frames_ = frames;
    if (reset || since_ < 0) {
      since_ = now_us;
      if (reset) attempts_ = 0;
      return false;
    }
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
