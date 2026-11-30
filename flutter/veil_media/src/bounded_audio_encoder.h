#ifndef VEIL_BOUNDED_AUDIO_ENCODER_H_
#define VEIL_BOUNDED_AUDIO_ENCODER_H_

#include <algorithm>
#include <array>
#include <atomic>
#include <memory>
#include <optional>
#include <utility>

#include "api/audio_codecs/audio_encoder.h"
#include "api/audio_codecs/audio_encoder_factory.h"
#include "api/audio_codecs/builtin_audio_encoder_factory.h"
#include "api/make_ref_counted.h"
#include "rtc_base/time_utils.h"
#include "veil_audio_encode_timing.h"
#include "veil_audio_adaptor_config.h"
#include "veil_audio_packet_priority.h"
#include "system_wrappers/include/clock.h"

namespace veil_media {

// ANA receives a gross allocation, including per-packet overhead. The ordinary
// allocator's maximum uses the shortest supported duration; after ANA chooses
// longer packets that maximum can buy more payload than the codec ceiling.
// Bound the allocation for the duration ANA will choose, without replacing the
// Opus encoder, changing timestamps, or implementing another codec.
class BoundedAudioEncoder final : public webrtc::AudioEncoder {
 public:
  explicit BoundedAudioEncoder(
      std::unique_ptr<webrtc::AudioEncoder> inner,
      std::shared_ptr<std::atomic<int>> packet_duration = {}, uint32_t trace_ssrc = 0,
      std::shared_ptr<AudioPacketPriority> priority = {}, webrtc::Clock* clock = nullptr)
      : inner_(std::move(inner)), packet_duration_(std::move(packet_duration)),
        timing_(trace_ssrc, inner_->RtpTimestampRateHz()),
        priority_(std::move(priority)), clock_(clock) {}

  int SampleRateHz() const override { return inner_->SampleRateHz(); }
  size_t NumChannels() const override { return inner_->NumChannels(); }
  int RtpTimestampRateHz() const override { return inner_->RtpTimestampRateHz(); }
  size_t Num10MsFramesInNextPacket() const override {
    return inner_->Num10MsFramesInNextPacket();
  }
  size_t Max10MsFramesInAPacket() const override {
    return inner_->Max10MsFramesInAPacket();
  }
  int GetTargetBitrate() const override { return inner_->GetTargetBitrate(); }
  void Reset() override {
    last_allocation_.reset();
    if (priority_) priority_->ResetAudio();
    inner_->Reset();
    ClampPayloadTarget();
  }
  bool SetFec(bool on) override { return inner_->SetFec(on); }
  bool SetDtx(bool on) override { return inner_->SetDtx(on); }
  bool GetDtx() const override { return inner_->GetDtx(); }
  bool SetApplication(Application app) override { return inner_->SetApplication(app); }
  void SetMaxPlaybackRate(int hz) override { inner_->SetMaxPlaybackRate(hz); }
  bool EnableAudioNetworkAdaptor(absl::string_view config) override {
    const auto context = config == kFramingAudioAdaptorConfig ? priority_ : nullptr;
    AudioPacketPriorityScope scope(context);
    const bool enabled = inner_->EnableAudioNetworkAdaptor(config);
    framing_enabled_ = enabled && config == kFramingAudioAdaptorConfig;
    last_allocation_.reset();
    priority_enabled_ = enabled && context != nullptr;
    if (framing_enabled_)
      min_payload_bps_ = kFramingAudioMinPayloadBps;
    if (priority_) {
      if (priority_enabled_) priority_->Enable();
      else priority_->Disable();
    }
    last_long_allowed_.reset();
    ClampPayloadTarget();
    return enabled;
  }
  void DisableAudioNetworkAdaptor() override {
    framing_enabled_ = false;
    last_allocation_.reset();
    priority_enabled_ = false;
    if (priority_) priority_->Disable();
    inner_->DisableAudioNetworkAdaptor();
  }
  void OnReceivedUplinkPacketLossFraction(float fraction) override {
    inner_->OnReceivedUplinkPacketLossFraction(fraction);
    ClampPayloadTarget();
  }
  void OnReceivedRtt(int ms) override {
    inner_->OnReceivedRtt(ms);
    ClampPayloadTarget();
  }
  void OnReceivedOverhead(size_t bytes) override {
    const bool changed = overhead_bytes_ != bytes;
    overhead_bytes_ = bytes;
    inner_->OnReceivedOverhead(bytes);
    if (changed && last_allocation_) {
      // ANA's last gross target was bounded for the old packet cost. The
      // transport can keep the same allocation when the route cost changes.
      OnReceivedUplinkAllocation(*last_allocation_);
    } else {
      ClampPayloadTarget();
    }
  }
  void OnReceivedTargetAudioBitrate(int bps) override {
    inner_->OnReceivedTargetAudioBitrate(std::clamp(bps, min_payload_bps_, kMaxPayloadBps));
  }
  void SetTargetBitrate(int bps) override { OnReceivedTargetAudioBitrate(bps); }
  void OnReceivedUplinkAllocation(webrtc::BitrateAllocationUpdate update) override {
    if (framing_enabled_) last_allocation_ = update;
    const int64_t raw_allocation_bps = update.target_bitrate.bps<int64_t>();
    // Target 25% headroom by reducing payload, but let minimum speech fund a
    // shorter packet while preserving at least 20% for transport/RTCP outside
    // this framing model. Removing that reserve entirely increases queueing.
    // This adds no BWE budget or relay priority.
    const int64_t budget = raw_allocation_bps / 4 * 3;
    const int64_t duration_budget = raw_allocation_bps / 5 * 4;
    const auto range = inner_->GetFrameLengthRange();
    int duration_ms = range ? static_cast<int>(range->second.ms()) : 60;
    // Matches the configured fast FrameLengthControllerV2's strict comparison
    // and supported durations. Limits apply to payload, not the gross budget.
    for (int candidate : std::array{20, 40, 60}) {
      // Receiver/codec constraints can narrow the range. Budgeting for a
      // longer, unavailable packet undercounts overhead and breaks the
      // payload floor when ANA subtracts the actual packet's overhead.
      if (range && (candidate < range->first.ms() ||
                    candidate > range->second.ms())) {
        continue;
      }
      if (duration_budget - OverheadBps(candidate) > min_payload_bps_) {
        duration_ms = candidate;
        break;
      }
    }
    const int64_t overhead = OverheadBps(duration_ms);
    // ANA's shortest-duration comparison is strict. At the minimum payload,
    // one bit/s distinguishes a funded short packet from an unfunded one.
    const int maximum_ms = range ? static_cast<int>(range->second.ms()) : 60;
    const int64_t minimum = overhead + min_payload_bps_ + (duration_ms < maximum_ms);
    update.target_bitrate = webrtc::DataRate::BitsPerSec(std::clamp<int64_t>(
        budget, minimum,
        overhead + kMaxPayloadBps));
    if (timing_.enabled())
      timing_.Allocation(webrtc::TimeMicros(), raw_allocation_bps,
                         update.target_bitrate.bps<int64_t>(), overhead_bytes_);
    inner_->OnReceivedUplinkAllocation(update);
    ClampPayloadTarget();
  }
  void SetReceiverFrameLengthRange(int min_ms, int max_ms) override {
    inner_->SetReceiverFrameLengthRange(min_ms, max_ms);
  }
  webrtc::ANAStats GetANAStats() const override { return inner_->GetANAStats(); }
  std::optional<std::pair<webrtc::TimeDelta, webrtc::TimeDelta>>
  GetFrameLengthRange() const override { return inner_->GetFrameLengthRange(); }
  std::optional<std::pair<webrtc::DataRate, webrtc::DataRate>>
  GetBitrateRange() const override { return inner_->GetBitrateRange(); }

 private:
  void ClampPayloadTarget() {
    // ANA can apply a bitrate before it has the uplink estimate required to
    // select a longer packet. Its gross budget then buys less than the speech
    // floor at the current duration. Loss/RTT/overhead updates also rerun ANA.
    // Clamp the actual codec target after those decisions; do not change ANA's
    // metrics, packet-duration choice, timestamps, or transport allocation.
    const int target = inner_->GetTargetBitrate();
    const int bounded = std::clamp(target, min_payload_bps_, kMaxPayloadBps);
    if (target != bounded) inner_->OnReceivedTargetAudioBitrate(bounded);
  }
  EncodedInfo EncodeImpl(uint32_t timestamp, std::span<const int16_t> audio,
                         webrtc::Buffer* encoded) override {
    if (priority_enabled_) {
      const auto now = clock_ ? clock_->TimeInMicroseconds() : webrtc::TimeMicros();
      const bool allowed = priority_->LongPacketsAllowed(now);
      if (last_long_allowed_ && *last_long_allowed_ != allowed) {
        // Reevaluate the cached real ANA metrics when source permission
        // changes. This is not a new bandwidth estimate or allocation grant.
        inner_->OnReceivedOverhead(overhead_bytes_);
        ClampPayloadTarget();
      }
      last_long_allowed_ = allowed;
    }
    if (timing_.enabled()) timing_.Input(timestamp, webrtc::TimeMicros());
    // Opus may select the next duration at this packet's boundary. Sample
    // before Encode, and publish only when an encoded packet actually exists.
    // A pending 10-ms input block or DTX suppression is not a new packet.
    const size_t blocks = inner_->Num10MsFramesInNextPacket();
    auto info = inner_->Encode(timestamp, audio, encoded);
    if (timing_.enabled() && info.encoded_bytes > 0)
      timing_.Encoded(info.encoded_timestamp, webrtc::TimeMicros(), blocks,
                      info.encoded_bytes);
    if (packet_duration_ && info.encoded_bytes > 0 && blocks > 0 && blocks <= 12) {
      packet_duration_->store(static_cast<int>(blocks * 10),
                              std::memory_order_relaxed);
    }
    if (priority_enabled_ && info.encoded_bytes > 0 && blocks > 0 && blocks <= 12)
      priority_->Encoded(static_cast<int>(blocks * 10));
    return info;
  }
  int64_t OverheadBps(int duration_ms) const {
    return static_cast<int64_t>(overhead_bytes_) * 8 * 1000 / duration_ms;
  }
  // Fixed group budgets retain the established 16..32-kbit API. The
  // unicast framing adaptor raises its floor before accepting PCM/feedback.
  int min_payload_bps_ = 16'000;
  static constexpr int kMaxPayloadBps = 32'000;
  size_t overhead_bytes_ = 0;
  std::unique_ptr<webrtc::AudioEncoder> inner_;
  std::shared_ptr<std::atomic<int>> packet_duration_;
  AudioEncodeTiming timing_;
  std::shared_ptr<AudioPacketPriority> priority_;
  webrtc::Clock* clock_;
  bool framing_enabled_ = false;
  std::optional<webrtc::BitrateAllocationUpdate> last_allocation_;
  bool priority_enabled_ = false;
  std::optional<bool> last_long_allowed_;
};

class BoundedAudioEncoderFactory : public webrtc::AudioEncoderFactory {
 public:
  explicit BoundedAudioEncoderFactory(
      std::shared_ptr<std::atomic<int>> packet_duration = {}, uint32_t trace_ssrc = 0,
      std::shared_ptr<AudioPacketPriority> priority = {})
      : inner_(webrtc::CreateBuiltinAudioEncoderFactory()),
        packet_duration_(std::move(packet_duration)), trace_ssrc_(trace_ssrc),
        priority_(std::move(priority)) {}
  std::vector<webrtc::AudioCodecSpec> GetSupportedEncoders() override {
    return inner_->GetSupportedEncoders();
  }
  std::optional<webrtc::AudioCodecInfo> QueryAudioEncoder(
      const webrtc::SdpAudioFormat& format) override {
    return inner_->QueryAudioEncoder(format);
  }
  std::unique_ptr<webrtc::AudioEncoder> Create(const webrtc::Environment& env,
      const webrtc::SdpAudioFormat& format, Options options) override {
    auto encoder = inner_->Create(env, format, options);
    if (!encoder || format.name != "opus") return encoder;
    return std::make_unique<BoundedAudioEncoder>(std::move(encoder),
                                                packet_duration_, trace_ssrc_, priority_, &env.clock());
  }
 private:
  webrtc::scoped_refptr<webrtc::AudioEncoderFactory> inner_;
  std::shared_ptr<std::atomic<int>> packet_duration_;
  const uint32_t trace_ssrc_;
  std::shared_ptr<AudioPacketPriority> priority_;
};

}  // namespace veil_media
#endif
