/* SPDX-License-Identifier: MIT
 *
 * veil_transport_shim.cc — see veil_transport_shim.h.
 *
 * Depends on the veilclient-ffi media datagram ABI (linked into the host app):
 * the channel is already open; we only send + set the recv callback.
 */

#include "veil_transport_shim.h"
#include "veil_rtcp_lane_filter.h"
#include <algorithm>
#include "veil_diag_log.h"

#include <atomic>
#include <cstdarg>
#include <cstddef>
#include <span>
#include <utility>
#include <vector>

#include "api/task_queue/task_queue_base.h"
#include "call/call.h"
#include "call/packet_receiver.h"
#include "modules/rtp_rtcp/include/rtp_rtcp_defines.h"  // kVideoPayloadTypeFrequency
#include "modules/rtp_rtcp/include/rtp_header_extension_map.h"
#include "modules/rtp_rtcp/source/rtp_header_extensions.h"
#include "modules/rtp_rtcp/source/ntp_time_util.h"
#include "modules/rtp_rtcp/source/rtcp_packet/common_header.h"
#include "modules/rtp_rtcp/source/rtcp_packet/nack.h"
#include "modules/rtp_rtcp/source/rtcp_packet/receiver_report.h"
#include "modules/rtp_rtcp/source/rtcp_packet/sender_report.h"
#include "modules/rtp_rtcp/source/rtcp_packet/transport_feedback.h"
#include "system_wrappers/include/clock.h"
#include "modules/rtp_rtcp/source/rtp_packet_received.h"
#include "modules/rtp_rtcp/source/rtp_util.h"  // webrtc::IsRtcpPacket
#include "rtc_base/copy_on_write_buffer.h"
#include "rtc_base/network/sent_packet.h"  // webrtc::SentPacketInfo
#include "rtc_base/numerics/sequence_number_util.h"
#include "rtc_base/time_utils.h"           // webrtc::TimeMillis

// veilclient-ffi ABI (crates/veilclient-ffi/include/veil_media_abi.h). The
// symbols are statically present in the host process (veilclient_ffi is linked
// into the app), so we declare them here rather than crossing the crate include.
extern "C" {
int veil_media_send_datagram(uint64_t chan, const uint8_t* ptr, size_t len);
int veil_media_send_video_control_datagram(uint64_t chan, const uint8_t* ptr, size_t len);
typedef void (*VeilMediaRecvFn)(void* ctx, const uint8_t* ptr, size_t len);
int veil_media_set_recv_callback(uint64_t chan, VeilMediaRecvFn cb, void* ctx);
}

namespace veil_media {
namespace {
constexpr uint8_t kVp8PayloadType = 96;
constexpr int64_t kHoldThresholdNs = 75 * 1000 * 1000;
constexpr uint32_t kAudioPlayoutAppName = 0x56415031u;  // "VAP1"
constexpr uint32_t kAudioPlayoutReserveAppName = 0x56415034u;  // "VAP4"
constexpr uint32_t kUnknownPlayout = 0xffffffffu;
// Match CallAudioPlayoutReserve and the NetEq adaptive target limit.
constexpr int kNominalPlayoutTargetMs = AudioPlayoutSnapshot::kNominalTargetMs;
constexpr int kMaximumPlayoutTargetMs = AudioPlayoutSnapshot::kMaximumTargetMs;
constexpr int kMaximumPlayoutReserveMs = AudioPlayoutSnapshot::kMaximumReserveMs;

uint32_t read_be32(const uint8_t* p) {
  return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 |
         uint32_t(p[2]) << 8 | uint32_t(p[3]);
}
void write_be32(uint8_t* p, uint32_t value) {
  for (int i = 0; i < 4; ++i) p[i] = value >> (24 - i * 8);
}

void slog(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  veil_media::diag::vlog(fmt, ap);
  va_end(ap);
}
}  // namespace

void RememberVideoLossPacket(VideoPacketHistory& history,
                             std::span<const uint8_t> bytes,
                             uint32_t local_ssrc, int64_t now_us) {
  if (!local_ssrc) return;
  webrtc::RtpHeaderExtensionMap extensions;
  extensions.Register<webrtc::TransportSequenceNumber>(webrtc::RtpHeaderExtensionId(1));
  webrtc::RtpPacketReceived packet(&extensions);
  uint16_t transport;
  if (!packet.Parse(bytes) || packet.Ssrc() != local_ssrc ||
      packet.PayloadType() != 96) return;
  const bool has_transport =
      packet.GetExtension<webrtc::TransportSequenceNumber>(&transport);
  history.Record(has_transport ? std::optional<uint16_t>(transport) : std::nullopt,
                 packet.SequenceNumber(), packet.Timestamp(),
                 packet.payload_size() > 0, now_us);
}

VeilTransportShim::VeilTransportShim(uint64_t veil_chan,
                                     webrtc::Call* call,
                                     webrtc::TaskQueueBase* network_queue,
                                     webrtc::Call* video_call,
                                     webrtc::TaskQueueBase* video_network_queue,
                                     std::shared_ptr<RtcpSendStats> group_rtcp_stats,
                                     std::shared_ptr<AudioPacketPriority> audio_priority,
                                     std::shared_ptr<VideoPacketHistory> video_history)
    : audio_priority_(std::move(audio_priority)),
      veil_chan_(veil_chan), call_(call), network_queue_(network_queue),
      video_call_(video_call), video_network_queue_(video_network_queue),
      audio_ingress_diagnostics_(diag::enabled()),
      audio_trace_capacity_(diag::rtp_trace_capacity()),
      video_packet_history_(video_history ? std::move(video_history)
                                          : std::make_shared<VideoPacketHistory>()),
      group_rtcp_stats_(std::move(group_rtcp_stats)) {}

VeilTransportShim::~VeilTransportShim() {
  Stop();
  // A task posted to the network queue may still be waiting to run after
  // Stop cleared its buffers. Clearing this flag makes that task harmless
  // — it either already finished (the destructor waited for it here) or it
  // will find `alive == false` and touch nothing (report27 V23).
  for (const auto& guard : task_guards_) {
    std::lock_guard<std::mutex> lock(guard->mu);
    guard->alive = false;
  }
}

void VeilTransportShim::MarkVideoFrame(std::span<const uint8_t> packet,
                                       AtomicVideoCadence* cadence) {
  if (cadence == nullptr || packet.size() < 12 || (packet[0] >> 6) != 2 ||
      (packet[1] & 0x7f) != kVp8PayloadType || (packet[1] & 0x80) == 0) {
    return;
  }
  const int64_t now_ns = webrtc::TimeMicros() * 1000;
  int64_t expected_first = 0;
  cadence->first_ns.compare_exchange_strong(expected_first, now_ns,
                                             std::memory_order_relaxed);
  const int64_t previous =
      cadence->last_ns.exchange(now_ns, std::memory_order_relaxed);
  if (previous != 0) {
    const int64_t gap = now_ns - previous;
    int64_t old_max = cadence->max_gap_ns.load(std::memory_order_relaxed);
    while (gap > old_max &&
           !cadence->max_gap_ns.compare_exchange_weak(
               old_max, gap, std::memory_order_relaxed)) {
    }
    if (gap >= kHoldThresholdNs) {
      cadence->holds_75ms.fetch_add(1, std::memory_order_relaxed);
    }
  }
  cadence->frames.fetch_add(1, std::memory_order_relaxed);
}

VideoCadenceSnapshot VeilTransportShim::Snapshot(
    const AtomicVideoCadence& cadence) {
  return {
      cadence.frames.load(std::memory_order_relaxed),
      cadence.first_ns.load(std::memory_order_relaxed),
      cadence.last_ns.load(std::memory_order_relaxed),
      cadence.max_gap_ns.load(std::memory_order_relaxed),
      cadence.holds_75ms.load(std::memory_order_relaxed),
  };
}

VideoCadenceSnapshot VeilTransportShim::outbound_video_cadence() const {
  return Snapshot(outbound_video_cadence_);
}

VideoCadenceSnapshot VeilTransportShim::inbound_video_cadence() const {
  return Snapshot(inbound_video_cadence_);
}

VideoCadenceSnapshot VeilTransportShim::delivered_video_cadence() const {
  return Snapshot(delivered_video_cadence_);
}

AudioSendSnapshot VeilTransportShim::audio_send_stats() const {
  return audio_send_stats_.snapshot(webrtc::TimeMicros() * 1000);
}

void VeilTransportShim::SetVideoSendPaused(bool paused) {
  if (!paused && video_send_paused_.load()) ResumeVideoLossEvidence();
  video_send_paused_.store(paused);
  if (audio_priority_) audio_priority_->PauseVideo(paused, webrtc::TimeMicros());
}

RtpSendSnapshot VeilTransportShim::video_send_stats() const {
  return video_send_stats_.snapshot(webrtc::TimeMicros() * 1000);
}

int64_t VeilTransportShim::audio_payload_receive_age_ms() const {
  const auto arrived = audio_payload_arrived_us_.load(std::memory_order_relaxed);
  const auto now = webrtc::TimeMicros();
  return arrived > 0 && now >= arrived ? (now - arrived) / 1000 : -1;
}

void VeilTransportShim::Start() {
  bool expected = false;
  if (!started_.compare_exchange_strong(expected, true)) return;
  if (audio_ingress_diagnostics_) {
    audio_ingress_samples_.reserve(audio_trace_capacity_);
    std::lock_guard<std::mutex> lock(audio_send_diagnostics_mu_);
    audio_send_samples_.reserve(audio_trace_capacity_);
  }
  const int rc = veil_media_set_recv_callback(
      veil_chan_, &VeilTransportShim::OnVeilDatagram, this);
  if (rc == 0) receive_channels_.push_back(veil_chan_.load());
  // A failed registration is a silently dead inbound leg — surface it.
  slog("shim Start chan=%llu recv_cb rc=%d", (unsigned long long)veil_chan_.load(),
       rc);
}

void VeilTransportShim::Stop() {
  bool expected = true;
  if (!started_.compare_exchange_strong(expected, false)) return;
  video_remb_cadence_.Reset();
  audio_mirror_chan_.store(0, std::memory_order_release);
  for (const auto channel : receive_channels_)
    veil_media_set_recv_callback(channel, nullptr, nullptr);
  receive_channels_.clear();
  slog("shim Stop chan=%llu recv_cb cleared", (unsigned long long)veil_chan_.load());
  // Fence a delivery already in progress before the owner destroys Call.
  // Pending tasks need not run: release their packets here, with no one-second
  // wait on a busy WebRTC network queue.
  std::scoped_lock lock(task_guards_[0]->mu, task_guards_[1]->mu);
  inbound_queue_.Clear();
  if (!audio_ingress_samples_.empty()) {
    if (const char* path = diag::path()) {
      if (FILE* file = std::fopen(path, "a")) {
        std::fprintf(file, "audio.rtp.ingress.begin count=%zu limit=%zu ssrc=%u\n",
                     audio_ingress_samples_.size(), audio_trace_capacity_,
                     remote_audio_ssrc_.load(std::memory_order_relaxed));
        for (const auto& sample : audio_ingress_samples_) {
          std::fprintf(file,
              "audio.rtp.ingress seq=%u timestamp=%u arrived_us=%lld drained_us=%lld payload_bytes=%zu\n",
              unsigned(sample.sequence), unsigned(sample.timestamp),
              (long long)sample.arrived_us, (long long)sample.drained_us,
              sample.payload_bytes);
        }
        std::fclose(file);
      }
    }
    audio_ingress_samples_.clear();
  }
  {
    std::lock_guard<std::mutex> lock(audio_send_diagnostics_mu_);
    if (!audio_send_samples_.empty()) {
      if (const char* path = diag::path()) {
        if (FILE* file = std::fopen(path, "a")) {
          std::fprintf(file, "audio.rtp.send.begin count=%zu limit=%zu ssrc=%u\n",
                       audio_send_samples_.size(), audio_trace_capacity_,
                       local_audio_ssrc_.load(std::memory_order_relaxed));
          for (const auto& sample : audio_send_samples_) {
            std::fprintf(file,
                "audio.rtp.send seq=%u timestamp=%u attempted_us=%lld admitted_us=%lld packet_bytes=%zu accepted=%d\n",
                unsigned(sample.sequence), unsigned(sample.timestamp),
                (long long)sample.attempted_us, (long long)sample.admitted_us,
                sample.packet_bytes, sample.accepted ? 1 : 0);
          }
          std::fclose(file);
        }
      }
      audio_send_samples_.clear();
    }
  }
}

bool VeilTransportShim::RebindChannel(uint64_t veil_chan, bool retain_previous_receiver) {
  if (veil_chan == 0 || !started_.load(std::memory_order_acquire)) return false;
  const auto previous = veil_chan_.load(std::memory_order_acquire);
  if (previous == veil_chan) return true;
  // The SDK validates the candidate before replacing any registration, and
  // fences a callback already running on the old owner. With different peers
  // both registrations can coexist: each direction may choose a different
  // route, and a local outbound switch does not move the peer's outbound leg.
  if (veil_media_set_recv_callback(
          veil_chan, &VeilTransportShim::OnVeilDatagram, this) != 0) return false;
  // An alternate belongs to the previous outbound generation. The host can
  // qualify/reinstall it after committing this handover, never implicitly.
  audio_mirror_chan_.store(0, std::memory_order_release);
  video_remb_cadence_.Reset();
  {
    std::lock_guard lock(audio_feedback_mu_);
    auto* clock = webrtc::Clock::GetRealTimeClock();
    rtcp_route_clock_.Reset(webrtc::CompactNtp(clock->CurrentNtpTime()));
    video_loss_persistence_.RouteChanged();
    route_feedback_after_us_ = webrtc::TimeMicros();
    video_payload_loss_.Reset(route_feedback_after_us_);
    // Loss and jitter measured on the old outbound path must not shed video
    // on the new one. Fence queued reports by their ingress time.
    // Receiver playout evidence and live media counters survive the switch.
    audio_feedback_ = {};
    video_feedback_ = {};
    audio_feedback_.route_epoch = rtcp_route_clock_.epoch();
    video_feedback_.route_epoch = rtcp_route_clock_.epoch();
    veil_chan_.store(veil_chan, std::memory_order_release);
  }
  receive_channels_.push_back(veil_chan);
  if (!retain_previous_receiver) ReleaseReceiveChannel(previous);
  return true;
}

bool VeilTransportShim::ReleaseReceiveChannel(uint64_t veil_chan) {
  if (!veil_chan || veil_chan == veil_chan_.load(std::memory_order_acquire)) return false;
  const auto found = std::find(receive_channels_.begin(), receive_channels_.end(), veil_chan);
  if (found == receive_channels_.end()) return true;
  veil_media_set_recv_callback(veil_chan, nullptr, nullptr);
  receive_channels_.erase(found);
  return true;
}

bool VeilTransportShim::SendRtp(std::span<const uint8_t> packet,
                                const webrtc::PacketOptions& options) {
  if (video_send_paused_.load() && IsSecondaryInboundRtp(packet)) return false;
  const bool guarded_video = audio_priority_ && IsSecondaryInboundRtp(packet);
  if (guarded_video && !audio_priority_->BeginVideo()) return false;
  MarkVideoFrame(packet, &outbound_video_cadence_);
  const int64_t started_ns = webrtc::TimeMicros() * 1000;
  const bool audio = audio_send_stats_.mark_attempt(
      packet, local_audio_ssrc_.load(std::memory_order_relaxed), started_ns);
  const bool video = video_send_stats_.mark_attempt(
      packet, local_video_ssrc_.load(std::memory_order_relaxed), started_ns, 96);
  if (video) RememberVideoLossPacket(*video_packet_history_, packet,
      local_video_ssrc_.load(std::memory_order_relaxed), started_ns / 1000);
  const int rc =
      veil_media_send_datagram(veil_chan_, packet.data(), packet.size());
  if (guarded_video) audio_priority_->EndVideo(rc == 0, webrtc::TimeMicros());
  if (audio_ingress_diagnostics_ && video)
    video_loss_trace_.Rtp(packet, local_video_ssrc_.load(), 's', started_ns/1000, rc);
  if (video) {
    video_send_stats_.mark_result(started_ns, webrtc::TimeMicros() * 1000,
                                  rc == 0, options.is_media);
    if (rc == 0 && options.is_media && (packet[1] & 0x80)) {
      video_admitted_frame_markers_.fetch_add(1, std::memory_order_relaxed);
    }
  }
  if (audio) {
    const int64_t admitted_us = webrtc::TimeMicros();
    audio_send_stats_.mark_result(started_ns, admitted_us * 1000, rc == 0);
    if (audio_ingress_diagnostics_ && packet.size() >= 12) {
      std::lock_guard<std::mutex> lock(audio_send_diagnostics_mu_);
      if (started_.load() && audio_send_samples_.size() < audio_trace_capacity_) {
        audio_send_samples_.push_back({
            uint16_t(uint16_t(packet[2]) << 8 | uint16_t(packet[3])),
            read_be32(packet.data() + 4), started_ns / 1000, admitted_us,
            packet.size(), rc == 0});
      }
    }
  }
  bool mirrored = false;
  const auto mirror = audio_mirror_chan_.load(std::memory_order_acquire);
  if (mirror && mirror != veil_chan_.load(std::memory_order_acquire) &&
      AudioPayloadKey(packet, local_audio_ssrc_.load(std::memory_order_relaxed))) {
    // Both calls only try to enqueue onto independent, bounded native pumps.
    // The secondary pump never waits for the primary's route/connection send.
    audio_mirror_attempts_.fetch_add(1, std::memory_order_relaxed);
    mirrored = veil_media_send_datagram(mirror, packet.data(), packet.size()) == 0;
    if (mirrored) {
      audio_mirror_queued_.fetch_add(1, std::memory_order_relaxed);
      audio_mirror_bytes_.fetch_add(packet.size(), std::memory_order_relaxed);
    }
  }
  static const bool diagnostics_enabled = diag::enabled();
  if (diagnostics_enabled) {
    static std::atomic<uint64_t> n{0};
    const uint64_t c = n.fetch_add(1);
    if (c % 100 == 0)
      slog("shim SendRtp #%llu chan=%llu len=%zu rc=%d",
           (unsigned long long)c, (unsigned long long)veil_chan_.load(),
           packet.size(), rc);
  }
  // rc: 0 queued, 1 dropped (queue full), -1 invalid. Queue-full means this
  // packet already lost its real-time slot; report it as unsent so WebRTC does
  // not treat local buffering as healthy delivery and build a stale tail.
  const bool sent = rc == 0 || mirrored;
  if (sent) {
    outbound_packet_count_.fetch_add(1, std::memory_order_relaxed);
    outbound_byte_count_.fetch_add(packet.size(), std::memory_order_relaxed);
  } else {
    outbound_dropped_count_.fetch_add(1, std::memory_order_relaxed);
  }

  // Close the send-side GCC timing loop. Our datagram send is synchronous on
  // the network thread, so stamp "now" and report immediately.
  if (sent && options.packet_id != -1) {
    (IsSecondaryInboundRtp(packet) ? video_call_ : call_)->OnSentPacket(
        webrtc::SentPacketInfo(options.packet_id, webrtc::TimeMillis()));
  }
  return sent;
}

bool VeilTransportShim::SendRtcp(std::span<const uint8_t> packet,
                                 const webrtc::PacketOptions& options) {
  return SendRtcpOnSource(packet, options, false);
}

bool VeilTransportShim::SendVideoRtcp(std::span<const uint8_t> packet,
                                      const webrtc::PacketOptions& options) {
  return SendRtcpOnSource(packet, options, true);
}

bool VeilTransportShim::SendRtcpOnSource(std::span<const uint8_t> packet,
                                         const webrtc::PacketOptions& options,
                                         bool video) {
  (void)options;  // RTCP carries no packet_id to feed back.
  const auto scope = veil_chan_.load(std::memory_order_acquire);
  const auto sent_us = webrtc::TimeMicros();
  if (video && !video_remb_cadence_.Allow(packet, sent_us, scope)) {
    if (group_rtcp_stats_) group_rtcp_stats_->Coalesced(1);
    return true;
  }
  std::vector<uint8_t> compound;
  LocalAudioPlayout sample;
  LocalAudioRecovery recovery;
  VideoDeliveryReport delivery;
  {
    std::lock_guard lock(audio_feedback_mu_);
    if (video && local_video_delivery_.origin &&
        sent_us >= static_cast<int64_t>(local_video_delivery_.sampled_us) &&
        sent_us - local_video_delivery_.sampled_us <= 3'000'000)
      delivery = local_video_delivery_;
  }
  std::optional<AudioConcealmentReport> concealment;
  if (!video) {
    std::lock_guard lock(audio_feedback_mu_);
    sample = local_audio_playout_;
    recovery = local_audio_recovery_;
    if (local_audio_concealment_.enabled())
      concealment = local_audio_concealment_.Report(sent_us);
  }
  bool append = (delivery.origin || (!video && (sample.enabled || recovery.enabled || concealment))) &&
                started_.load(std::memory_order_acquire);
  // Keep RTCP's original report/SDES framing and do not append after BYE or
  // padding. Old endpoints can ignore the optional APP name (RFC 3550 §6.7).
  for (size_t offset = 0; append && offset < packet.size();) {
    webrtc::rtcp::CommonHeader header;
    if (!header.Parse(packet.data() + offset, packet.size() - offset) ||
        header.type() == 203 || (packet[offset] & 0x20) != 0) {
      append = false;
      break;
    }
    offset += header.packet_size();
  }
  if (append && !packet.empty()) {
    compound.assign(packet.begin(), packet.end());
    if (delivery.origin) {
      const auto app = EncodeVideoDelivery(local_video_ssrc_.load(), delivery);
      compound.insert(compound.end(), app.begin(), app.end());
    }
    if (sample.enabled) {
      const auto append_playout = [&](uint32_t name, uint32_t value) {
        const size_t at = compound.size();
        compound.resize(at + 28);
        auto* app = compound.data() + at;
        app[0] = 0x80;
        app[1] = 204;
        app[2] = 0;
        app[3] = 6;
        write_be32(app + 4, local_audio_ssrc_.load(std::memory_order_relaxed));
        write_be32(app + 8, name);
        write_be32(app + 12, sample.remote_ssrc);
        write_be32(app + 16, static_cast<uint32_t>(sample.sequence >> 32));
        write_be32(app + 20, static_cast<uint32_t>(sample.sequence));
        write_be32(app + 24, value);
      };
      const int64_t now_us = webrtc::TimeMicros();
      const bool fresh = sample.sampled_us > 0 && sample.sampled_us <= now_us &&
                         now_us - sample.sampled_us <= 3'000'000;
      append_playout(kAudioPlayoutAppName, fresh && sample.delay_ms >= 0
          ? static_cast<uint32_t>(sample.delay_ms) : kUnknownPlayout);
      if (fresh && sample.reserve_ms > 0)
        append_playout(kAudioPlayoutReserveAppName, sample.reserve_ms);
    }
    if (recovery.enabled) {
      const auto app = EncodeAudioRecovery(
          local_audio_ssrc_.load(std::memory_order_relaxed),
          recovery.remote_ssrc, recovery.sequence, recovery.sample,
          recovery.sampled_us, webrtc::TimeMicros());
      compound.insert(compound.end(), app.begin(), app.end());
    }
    if (concealment) {
      const auto app = EncodeAudioConcealment(
          local_audio_ssrc_.load(std::memory_order_relaxed), *concealment);
      compound.insert(compound.end(), app.begin(), app.end());
    }
    packet = std::span<const uint8_t>(compound);
  }
  const int rc = video
      ? veil_media_send_video_control_datagram(veil_chan_, packet.data(), packet.size())
      : veil_media_send_datagram(veil_chan_, packet.data(), packet.size());
  if (audio_ingress_diagnostics_)
    video_loss_trace_.Rtcp(packet, 's', sent_us, rc);
  if (rc == 0) {
    if (video) video_remb_cadence_.Accepted(packet, sent_us, scope);
    if (group_rtcp_stats_) group_rtcp_stats_->Record(packet, video);
    if (video) {
      outbound_video_rtcp_packet_count_.fetch_add(1, std::memory_order_relaxed);
      outbound_video_rtcp_byte_count_.fetch_add(packet.size(), std::memory_order_relaxed);
    }
    outbound_rtcp_packet_count_.fetch_add(1, std::memory_order_relaxed);
    outbound_rtcp_byte_count_.fetch_add(packet.size(), std::memory_order_relaxed);
    outbound_packet_count_.fetch_add(1, std::memory_order_relaxed);
    outbound_byte_count_.fetch_add(packet.size(), std::memory_order_relaxed);
    return true;
  }
  outbound_dropped_count_.fetch_add(1, std::memory_order_relaxed);
  return false;
}

// static — invoked on a tokio worker thread (foreign to WebRTC). Queue a copy;
// the borrowed `ptr` is only valid for this call. Only authenticated plaintext
// reaches this callback; lane selection is private to this endpoint.
void VeilTransportShim::OnVeilDatagram(void* ctx, const uint8_t* ptr,
                                       size_t len) {
  auto* self = static_cast<VeilTransportShim*>(ctx);
  if (self == nullptr || ptr == nullptr || len == 0) return;
  if (!self->started_.load(std::memory_order_acquire)) return;
  MarkVideoFrame(std::span<const uint8_t>(ptr, len),
                 &self->inbound_video_cadence_);
  const int64_t arrived_us = webrtc::TimeMicros();
  const auto enqueue = [self, ptr, len, arrived_us](bool secondary) {
    const auto admission = self->inbound_queue_.PushToLane(
        std::span<const uint8_t>(ptr, len), secondary, arrived_us);
    if (admission == InboundPacketQueue::Admission::Dropped) {
      const auto dropped = self->inbound_dropped_overload_.fetch_add(
          1, std::memory_order_relaxed) + 1;
      if (dropped == 1 || dropped % 500 == 0)
        slog("shim drop inbound overload chan=%llu len=%zu drops=%llu",
             (unsigned long long)self->veil_chan_.load(), len, (unsigned long long)dropped);
      return false;
    }
    if (admission == InboundPacketQueue::Admission::ScheduleDrain)
      self->PostInboundDrain(secondary);
    return true;
  };
  const bool rtcp = webrtc::IsRtcpPacket(std::span<const uint8_t>(ptr, len));
  const bool accepted = enqueue(IsSecondaryInboundRtp(std::span<const uint8_t>(ptr, len)));
  // Each Call owns independent SSRC/TWCC state. Delivery additionally filters
  // REMB: upstream does not check that message's target list before applying it.
  // A slow video network/worker queue cannot hold the audio copy.
  const bool accepted_video = rtcp && enqueue(true);
  if (self->audio_ingress_diagnostics_) {
    const std::span<const uint8_t> packet(ptr, len);
    if (rtcp) self->video_loss_trace_.Rtcp(packet, 'r', arrived_us, accepted ? 0 : 1,
                                         accepted_video ? 0 : 1);
    else self->video_loss_trace_.Rtp(packet, self->remote_video_ssrc_.load(),
                                    'r', arrived_us, accepted ? 0 : 1);
  }
  if (accepted) {
    if (self->inbound_packet_count_.load(std::memory_order_relaxed) == 0)
      slog("shim first inbound chan=%llu len=%zu", (unsigned long long)self->veil_chan_.load(), len);
    self->inbound_packet_count_.fetch_add(1, std::memory_order_relaxed);
    self->inbound_byte_count_.fetch_add(len, std::memory_order_relaxed);
  }
}

void VeilTransportShim::PostInboundDrain(bool secondary) {
  auto* queue = secondary ? video_network_queue_ : network_queue_;
  queue->PostTask(
      [self = this, secondary, guard = task_guards_[secondary]]() {
        // The guard outlives the shim; the shim does not outlive the guard's
        // flag. Everything below touches `self`, so all of it is inside.
        std::lock_guard<std::mutex> lock(guard->mu);
        if (!guard->alive) return;
        auto packet = self->inbound_queue_.PopLane(secondary);
        if (!packet) return;
        if (self->started_.load(std::memory_order_acquire)) {
          self->DeliverOnNetworkThread(std::span<const uint8_t>(packet->bytes),
                                       secondary, packet->arrived_us);
        }
        // Yield after every packet so this shim cannot monopolize the shared
        // network queue or another peer in a group call. The guard also covers
        // posting the successor: no raw self access can outlive destruction.
        self->PostInboundDrain(secondary);
      });
}

RtcpFeedbackSnapshot VeilTransportShim::audio_feedback() const {
  if (!started_.load(std::memory_order_acquire)) return {};
  std::lock_guard lock(audio_feedback_mu_);
  return audio_feedback_;
}

RtcpFeedbackSnapshot VeilTransportShim::video_feedback() const {
  if (!started_.load(std::memory_order_acquire)) return {};
  std::lock_guard lock(audio_feedback_mu_);
  return video_feedback_;
}

void VeilTransportShim::SetLocalVideoDelivery(uint32_t remote, uint64_t bytes,
    uint64_t frames, uint32_t timestamp, int delay, int64_t sampled, int target) {
  if (!remote || delay < 0 || delay > 60000 || sampled <= 0 ||
      target < -1 || target > 60000) return;
  bool send = false;
  {
    std::lock_guard lock(audio_feedback_mu_);
    const auto& old = local_video_delivery_;
    const uint64_t origin = !old.origin || old.target_ssrc != remote ||
        bytes < old.bytes || frames < old.frames ? sampled : old.origin;
    local_video_delivery_ = {remote, origin, uint64_t(sampled), bytes, frames,
                              timestamp, uint32_t(delay), target < 0 ? std::nullopt :
                                  std::optional<uint32_t>(target)};
    // A bounded receiver report avoids waiting several seconds for the
    // ordinary RTCP timer at the one-fps startup floor. No padding/probe data.
    if (frames && sampled - video_delivery_sent_us_ >= 950'000 &&
        started_.load(std::memory_order_acquire)) {
      video_delivery_sent_us_ = sampled;
      send = true;
    }
  }
  if (send) {
    std::array<uint8_t, 8> rr{0x80, 201, 0, 1};
    RecoveryWrite32(rr.data()+4, local_video_ssrc_.load());
    SendVideoRtcp(rr, {});
  }
}
std::string VeilTransportShim::video_delivery_json(int64_t now,
    uint32_t source_timestamp, uint64_t source_bytes, bool source_timestamp_valid) const {
  if (!started_.load(std::memory_order_acquire)) return "{}";
  const auto sent = video_send_stats();
  std::lock_guard lock(audio_feedback_mu_);
  const bool supplied = source_bytes || source_timestamp_valid;
  const bool clock_valid = supplied ? source_timestamp_valid : sent.payload_timestamp_valid;
  auto json = peer_video_delivery_.Json(now,
      supplied ? source_timestamp : sent.payload_timestamp,
      supplied ? source_bytes : sent.payload_bytes);
  if (json != "{}") {
    json.pop_back();
    json += ",\"route_epoch\":" + std::to_string(rtcp_route_clock_.epoch()) +
        ",\"source_epoch\":" + std::to_string(video_source_epoch_) +
        ",\"sent_timestamp_valid\":" + (clock_valid ? "true" : "false") + "}";
  }
  return json;
}

void VeilTransportShim::ResetVideoLossEvidence() {
  video_packet_history_->ResetRtpSequence();
  std::lock_guard lock(audio_feedback_mu_);
  ++video_source_epoch_;
  video_send_stats_.reset_payload_clock();
  video_loss_persistence_.Reset();
  video_payload_loss_.Reset(webrtc::TimeMicros());
  video_feedback_.persistent_loss_report_us = 0;
}

void VeilTransportShim::ResumeVideoLossEvidence() {
  const auto sent = video_packet_history_->LatestRtpSequence();
  std::lock_guard lock(audio_feedback_mu_);
  const auto now = webrtc::TimeMicros();
  video_loss_persistence_.ResumeAfter(sent, now);
  // Exact transport feedback can still report new packet losses, excluding
  // transmissions from before the resume boundary. GCC receives raw RTCP.
  video_payload_loss_.Reset(now);
  video_feedback_.persistent_loss_report_us = 0;
}

AudioPlayoutSnapshot VeilTransportShim::audio_playout_feedback() const {
  if (!started_.load(std::memory_order_acquire)) return {};
  std::lock_guard lock(audio_feedback_mu_);
  return audio_playout_feedback_;
}

void VeilTransportShim::SetLocalAudioRecovery(uint32_t remote_audio_ssrc,
                                              uint64_t sequence,
                                              AudioRecoverySample sample,
                                              int64_t sampled_us) {
  std::lock_guard lock(audio_feedback_mu_);
  local_audio_recovery_ = {true, remote_audio_ssrc, sequence, sample,
                           sampled_us};
  local_audio_soft_loss_.Observe(AudioSoftLossWindow::Kind::Catchup,
      sample.origin, sequence, AudioSoftLossWindow::CatchupSamples(sample.discarded_ms),
      sample.known && remote_audio_ssrc != 0,
      sample.last_discard_us > 0 && sample.last_discard_us <= sampled_us &&
          sampled_us - sample.last_discard_us <= 3'000'000, sampled_us);
}
bool VeilTransportShim::peer_audio_recovery_supported() const {
  std::lock_guard lock(audio_feedback_mu_);
  return peer_audio_recovery_.supported();
}
int64_t VeilTransportShim::peer_audio_recovery_report_us(int64_t now_us) const {
  std::lock_guard lock(audio_feedback_mu_);
  return peer_audio_recovery_.FreshReportUs(now_us);
}
AudioRecoveryCursor VeilTransportShim::peer_audio_recovery_snapshot() const {
  std::lock_guard lock(audio_feedback_mu_);
  return peer_audio_recovery_;
}

void VeilTransportShim::SetLocalAudioConcealment(
    uint32_t remote_audio_ssrc, uint64_t sequence, uint64_t origin,
    uint64_t concealed_samples, uint64_t silent_concealed_samples,
    int64_t sampled_us, bool advertise_recovery) {
  const auto now_us = webrtc::TimeMicros();
  bool notify = false;
  {
    std::lock_guard lock(audio_feedback_mu_);
    const bool event = local_audio_concealment_.Observe(
        remote_audio_ssrc, sequence, origin, concealed_samples,
        silent_concealed_samples, sampled_us);
    const auto counters = local_audio_concealment_.Report(sampled_us);
    local_audio_soft_loss_.Observe(AudioSoftLossWindow::Kind::Concealment,
        counters.origin, counters.sequence, counters.concealed_samples,
        counters.known, event, sampled_us);
    // Use the same bounded empty RR + APP path for fresh damage and for one
    // confirmed quiet interval while the longer damage window is still high.
    // Normal RTCP also carries these counters, but can be several seconds away.
    if (!started_.load(std::memory_order_acquire) || sampled_us <= 0 ||
        sampled_us > now_us || now_us - sampled_us > 3'000'000 ||
        (concealment_sent_us_ != 0 && now_us - concealment_sent_us_ < 1'000'000)) {
      return;
    }
    const auto& recovery = local_audio_recovery_;
    const bool paired = advertise_recovery && counters.known &&
        counters.sequence == sequence && recovery.sample.known &&
        recovery.remote_ssrc == remote_audio_ssrc &&
        recovery.sequence == sequence && recovery.sampled_us == sampled_us &&
        recovery.sample.origin == counters.origin;
    const auto damage = paired ? local_audio_soft_loss_.FreshReportUs(sampled_us) : 0;
    const auto recent = damage > last_confirmed_audio_damage_us_
        ? local_audio_soft_loss_.ProbeSamples(sampled_us) : std::nullopt;
    const bool confirm_recovery = recent && *recent < AudioSoftLossWindow::kProbeThresholdSamples;
    if (confirm_recovery) last_confirmed_audio_damage_us_ = damage;
    notify = event || confirm_recovery;
    if (notify) concealment_sent_us_ = now_us;
  }
  if (notify) {
    std::array<uint8_t, 8> rr{0x80, 201, 0, 1, 0, 0, 0, 0};
    write_be32(rr.data() + 4, local_audio_ssrc_.load(std::memory_order_relaxed));
    SendRtcp(rr, {});
  }
}
int64_t VeilTransportShim::peer_audio_concealment_report_us(int64_t now_us) const {
  std::lock_guard lock(audio_feedback_mu_);
  return peer_audio_concealment_.FreshReportUs(now_us);
}
int64_t VeilTransportShim::local_audio_concealment_report_us(int64_t now_us) const {
  std::lock_guard lock(audio_feedback_mu_);
  return local_audio_concealment_.FreshReportUs(now_us);
}
AudioSoftLossSnapshot VeilTransportShim::local_audio_soft_loss(int64_t now_us) const {
  std::lock_guard lock(audio_feedback_mu_);
  return {local_audio_soft_loss_.FreshAt(now_us), local_audio_soft_loss_.Samples(now_us),
          local_audio_soft_loss_.FreshReportUs(now_us),
          local_audio_soft_loss_.Probe(now_us)};
}
AudioSoftLossSnapshot VeilTransportShim::peer_audio_soft_loss(int64_t now_us) const {
  std::lock_guard lock(audio_feedback_mu_);
  return {peer_audio_soft_loss_.FreshAt(now_us), peer_audio_soft_loss_.Samples(now_us),
          peer_audio_soft_loss_.FreshReportUs(now_us),
          peer_audio_soft_loss_.Probe(now_us)};
}

void VeilTransportShim::SetLocalAudioPlayout(uint32_t remote_audio_ssrc,
                                            uint64_t sequence, int delay_ms,
                                            int64_t sampled_us,
                                            int buffered_ms, int target_ms) {
  const int reserve = target_ms > kNominalPlayoutTargetMs &&
      target_ms <= kMaximumPlayoutTargetMs && buffered_ms <= delay_ms &&
      delay_ms <= 60000 && buffered_ms >= target_ms - kNominalPlayoutTargetMs
      ? target_ms - kNominalPlayoutTargetMs : 0;
  std::lock_guard lock(audio_feedback_mu_);
  local_audio_playout_ = {true, remote_audio_ssrc, sequence,
                        delay_ms >= 0 && delay_ms <= 60000 ? delay_ms : -1,
                        sampled_us, reserve};
}

void VeilTransportShim::ObserveReceiverFeedback(std::span<const uint8_t> packet,
                                             int64_t arrived_us) {
  const uint32_t local = local_audio_ssrc_.load(std::memory_order_relaxed);
  const uint32_t video = local_video_ssrc_.load(std::memory_order_relaxed);
  if (local == 0 && video == 0) return;
  RtcpFeedbackSnapshot candidate, video_candidate;
  AudioPlayoutSnapshot playout;
  bool multiple_playout_delays = false;
  std::optional<std::pair<uint64_t, int>> playout_reserve;
  std::vector<std::pair<uint32_t, int>> audio_loss_intervals;
  std::vector<VideoPayloadLoss::Status> transport_statuses;
  bool transport_seen = false, transport_known = true;
  std::optional<VideoDeliveryReport> delivery;
  std::optional<AudioRecoveryReport> recovery;
  std::optional<AudioConcealmentReport> concealment;
  const auto observe = [&](const auto& blocks) {
    for (const auto& block : blocks) {
      const bool audio = local != 0 && block.source_ssrc() == local;
      if (!audio && (video == 0 || block.source_ssrc() != video)) continue;
      auto& sample = audio ? candidate : video_candidate;
      const auto highest = block.extended_high_seq_num();
      const int fraction = block.fraction_lost();
      if (audio) {
        if (fraction) audio_loss_intervals.emplace_back(highest, fraction);
        if (sample.arrived_us &&
            !webrtc::AheadOrAt(highest, sample.highest_sequence))
          continue;
      }
      sample.arrived_us = arrived_us;
      sample.loss_pct = (fraction * 100 + 128) / 256;
      sample.cumulative_lost = block.cumulative_lost();
      sample.highest_sequence = highest;
      // Preserve sub-one-percent loss and a lossy block followed by a healthy
      // block in the same valid compound packet.
      if (!audio && fraction) {
        sample.loss_report_us = arrived_us;
        sample.loss_report_fraction = std::max(
            sample.loss_report_fraction, fraction);
      }
      const uint32_t clock_rate = audio ? 48000 : 90000;
      sample.jitter_ms = static_cast<int>(uint64_t(block.jitter()) * 1000 / clock_rate);
      sample.last_sender_report = block.last_sr();
      if (block.last_sr() != 0) {
        auto* clock = webrtc::Clock::GetRealTimeClock();
        const uint32_t now = webrtc::CompactNtp(clock->ConvertTimestampToNtpTime(
            webrtc::Timestamp::Micros(arrived_us)));
        sample.rtt_ms = webrtc::CompactNtpRttToTimeDelta(
            now - block.delay_since_last_sr() - block.last_sr()).ms();
      }
    }
  };
  // Parse the entire compound packet before publishing any observation. The
  // channel, rather than the claimed RTCP sender SSRC, identifies the peer.
  for (size_t offset = 0; offset < packet.size();) {
    webrtc::rtcp::CommonHeader header;
    if (!header.Parse(packet.data() + offset, packet.size() - offset)) return;
    if (header.type() == webrtc::rtcp::ReceiverReport::kPacketType) {
      webrtc::rtcp::ReceiverReport report;
      if (!report.Parse(header)) return;
      observe(report.report_blocks());
    } else if (header.type() == webrtc::rtcp::SenderReport::kPacketType) {
      webrtc::rtcp::SenderReport report;
      if (!report.Parse(header)) return;
      observe(report.report_blocks());
    } else if (header.type() == 205 && header.count() == 15) {
      webrtc::rtcp::TransportFeedback feedback;
      if (!feedback.Parse(header)) return;
      // Audio and video Calls have independent transport sequence spaces.
      // Accept only an explicit video target from this authenticated peer.
      if (video && feedback.media_ssrc() == video && independent_transport_feedback()) {
        transport_seen = true;
        if (feedback.GetPacketStatusCount() + transport_statuses.size() >
            VideoPacketHistory::kCapacity) {
          transport_known = false;
        } else {
          feedback.ForAllPackets([&](uint16_t sequence, webrtc::TimeDelta delta) {
            const auto p = video_packet_history_->Find(sequence, arrived_us);
            if (!p) transport_known = false;
            else transport_statuses.push_back({*p, delta.IsFinite()});
          });
        }
      }
    } else if (header.type() == 204 && header.payload_size_bytes() >= 8 &&
               (read_be32(header.payload() + 4) == kVideoDeliveryAppName ||
                read_be32(header.payload() + 4) == kVideoDeliveryTargetAppName)) {
      if (delivery) return;
      delivery = DecodeVideoDelivery(
          {header.payload(), header.payload_size_bytes()}, header.count());
      if (!delivery) return;
    } else if (header.type() == 204 && header.payload_size_bytes() >= 8 &&
               read_be32(header.payload() + 4) == kAudioConcealmentAppName) {
      if (concealment) return;
      concealment = DecodeAudioConcealment(
          {header.payload(), header.payload_size_bytes()}, header.count());
      if (!concealment) return;
    } else if (header.type() == 204 && header.payload_size_bytes() >= 8 &&
               read_be32(header.payload() + 4) == kAudioRecoveryAppName) {
      if (recovery)
        return;  // ambiguous compound reports cannot partially apply
      recovery = DecodeAudioRecovery(
          {header.payload(), header.payload_size_bytes()}, header.count());
      if (!recovery) return;
    } else if (header.type() == 204 && header.payload_size_bytes() >= 8 &&
               (read_be32(header.payload() + 4) == kAudioPlayoutAppName ||
                read_be32(header.payload() + 4) == kAudioPlayoutReserveAppName)) {
      if (header.count() != 0 || header.payload_size_bytes() != 24) return;
      const auto* app = header.payload();
      const uint32_t value = read_be32(app + 20);
      const bool reserve = read_be32(app + 4) == kAudioPlayoutReserveAppName;
      if (reserve ? value == 0 || value > kMaximumPlayoutReserveMs
                  : value != kUnknownPlayout && value > 60000) return;
      // The authenticated channel identifies the participant; the target
      // SSRC binds the measurement to OUR audio, independently of video.
      if (local != 0 && read_be32(app + 8) == local) {
        const uint64_t sequence = uint64_t(read_be32(app + 12)) << 32 |
                                  read_be32(app + 16);
        if (reserve) {
          if (playout_reserve) return;
          playout_reserve.emplace(sequence, static_cast<int>(value));
        } else {
          multiple_playout_delays |= playout.supported;
          if (!playout.supported || sequence > playout.sequence) {
            playout = {true, sequence, arrived_us,
                       value == kUnknownPlayout ? -1 : static_cast<int>(value)};
          }
        }
      }
    }
    offset += header.packet_size();
  }
  // Credit belongs to this exact authenticated VAP1 sample, not any earlier
  // delay or another block in the same compound report.
  if (playout.supported && !multiple_playout_delays && playout_reserve &&
      playout.sequence == playout_reserve->first &&
      playout.delay_ms >= playout_reserve->second) {
    playout.reserve_ms = playout_reserve->second;
  }
  if (candidate.arrived_us > 0 || video_candidate.arrived_us > 0 ||
      playout.supported || recovery || concealment || delivery || transport_seen) {
    std::lock_guard lock(audio_feedback_mu_);
    if (transport_seen && arrived_us > route_feedback_after_us_) {
      video_payload_loss_.Observe(transport_statuses, transport_known, arrived_us);
      if (video_payload_loss_.FreshAt(arrived_us))
        video_feedback_.persistent_loss_report_us = std::max(
            video_feedback_.persistent_loss_report_us, video_payload_loss_.event_us());
    }
    if (delivery) peer_video_delivery_.Observe(*delivery, video, arrived_us);
    if (recovery) peer_audio_recovery_.Observe(*recovery, local, arrived_us);
    if (concealment) peer_audio_concealment_.Observe(*concealment, local, arrived_us);
    if (recovery && recovery->target_ssrc == local && local != 0) {
      peer_audio_soft_loss_.Observe(AudioSoftLossWindow::Kind::Catchup,
          recovery->origin, recovery->sequence,
          AudioSoftLossWindow::CatchupSamples(recovery->discarded_ms), recovery->known,
          recovery->age_ms != kUnknownRecoveryAge, arrived_us);
    }
    if (concealment && concealment->target_ssrc == local && local != 0) {
      peer_audio_soft_loss_.Observe(AudioSoftLossWindow::Kind::Concealment,
          concealment->origin, concealment->sequence, concealment->concealed_samples,
          concealment->known, concealment->age_ms != kUnknownRecoveryAge, arrived_us);
    }
    const bool current_audio = audio_feedback_.fresh_at(candidate.arrived_us);
    if (candidate.arrived_us > route_feedback_after_us_ &&
        candidate.arrived_us >= audio_feedback_.arrived_us &&
        (!current_audio ||
         webrtc::AheadOrAt(candidate.highest_sequence,
                           audio_feedback_.highest_sequence))) {
      candidate.route_epoch = rtcp_route_clock_.epoch();
      if (!rtcp_route_clock_.Accepts(candidate.last_sender_report)) candidate.rtt_ms = 0;
      // A repeated or reordered report for already covered RTP cannot renew
      // the loss event. Equal intervals can still refresh RTT or clear loss.
      if (audio_feedback_.arrived_us &&
          candidate.highest_sequence == audio_feedback_.highest_sequence) {
        candidate.loss_pct = current_audio
            ? std::min(candidate.loss_pct, audio_feedback_.loss_pct) : 0;
      } else {
        for (const auto& [highest, fraction] : audio_loss_intervals) {
          if (!current_audio || webrtc::AheadOf(highest, audio_feedback_.highest_sequence))
            candidate.loss_report_fraction =
                std::max(candidate.loss_report_fraction, fraction);
        }
      }
      if (candidate.loss_report_fraction) candidate.loss_report_us = arrived_us;
      // Keep two distinct observations for slow stats polls. All blocks in a
      // compound packet share one arrival time and can only yield one event.
      candidate.previous_loss_report_us = audio_feedback_.loss_report_us;
      if (candidate.loss_report_us <= audio_feedback_.loss_report_us) {
        candidate.previous_loss_report_us = audio_feedback_.previous_loss_report_us;
        candidate.loss_report_fraction = std::max(
            candidate.loss_report_fraction, audio_feedback_.loss_report_fraction);
        candidate.loss_report_us = audio_feedback_.loss_report_us;
      }
      audio_feedback_ = candidate;
    }
    if (video_candidate.arrived_us > route_feedback_after_us_ &&
        video_candidate.arrived_us >= video_feedback_.arrived_us) {
      video_candidate.route_epoch = rtcp_route_clock_.epoch();
      if (!rtcp_route_clock_.Accepts(video_candidate.last_sender_report)) video_candidate.rtt_ms = 0;
      video_candidate.loss_report_us = std::max(video_candidate.loss_report_us,
                                                video_feedback_.loss_report_us);
      const auto rr_event = video_loss_persistence_.Observe(
          video_candidate.cumulative_lost, video_candidate.highest_sequence, arrived_us);
      video_candidate.persistent_loss_report_us = std::max(
          video_feedback_.persistent_loss_report_us,
          video_payload_loss_.FreshAt(arrived_us) ? video_payload_loss_.event_us() : rr_event);
      video_feedback_ = video_candidate;
    }
    if (playout.supported && (!audio_playout_feedback_.supported ||
        playout.sequence > audio_playout_feedback_.sequence))
      audio_playout_feedback_ = playout;
  }
}

void VeilTransportShim::DeliverOnNetworkThread(
    std::span<const uint8_t> packet, bool secondary, int64_t arrived_us) {
  MarkVideoFrame(packet, &delivered_video_cadence_);
  webrtc::PacketReceiver* receiver = (secondary ? video_call_ : call_)->Receiver();
  if (receiver == nullptr) return;

  // rtcp-mux demux (RFC 5761): route by packet type.
  if (webrtc::IsRtcpPacket(packet)) {
    const auto filtered = FilterRtcpForSender(
        packet, (secondary ? local_video_ssrc_ : local_audio_ssrc_).load(
                    std::memory_order_relaxed));
    if (!filtered.valid) return;
    foreign_remb_blocks_[secondary ? 1 : 0].fetch_add(
        filtered.foreign_remb_blocks, std::memory_order_relaxed);
    if (filtered.bytes.empty()) return;
    if (secondary && group_nacks_) {
      for (size_t pos = 0; pos < filtered.bytes.size();) {
        webrtc::rtcp::CommonHeader block;
        if (!block.Parse(filtered.bytes.data() + pos, filtered.bytes.size() - pos)) break;
        pos += block.packet_size();
        if (block.type() != 205 || block.count() != webrtc::rtcp::Nack::kFeedbackMessageType)
          continue;
        webrtc::rtcp::Nack nack;
        if (nack.Parse(block) && nack.media_ssrc() == local_video_ssrc_.load())
          group_nacks_->Request(veil_chan_.load(), nack.packet_ids(), arrived_us);
      }
    }
    if (!secondary) ObserveReceiverFeedback(filtered.bytes, arrived_us);
    else if (audio_ingress_diagnostics_)
      video_loss_trace_.Rtcp(filtered.bytes, 'd', webrtc::TimeMicros(), 0);
    receiver->DeliverRtcpPacket(
        webrtc::CopyOnWriteBuffer(filtered.bytes.data(), filtered.bytes.size()));
    return;
  }

  // RTP: parse then deliver. Call::DeliverRtpPacket routes to the audio vs video
  // demuxer BY the MediaType (not a hint) — so pick it from the SSRC. Audio and
  // video share this one datagram channel; the video SSRC is registered via
  // SetRemoteVideoSsrc when a video recv stream is created.
  webrtc::RtpHeaderExtensionMap extensions;
  if (independent_transport_feedback()) {
    extensions.Register<webrtc::TransportSequenceNumber>(webrtc::RtpHeaderExtensionId(1));
  }
  webrtc::RtpPacketReceived rtp(&extensions);
  if (!rtp.Parse(packet)) return;
  // The default is -infinity. Preserve ingress time rather than stamping the
  // later drain turn: local queueing is not network jitter.
  rtp.set_arrival_time(webrtc::Timestamp::Micros(arrived_us));
  const uint32_t vssrc = remote_video_ssrc_.load();
  const bool is_video = (vssrc != 0 && rtp.Ssrc() == vssrc);
  if (secondary != is_video) return;
  if (!is_video && rtp.PayloadType() == 111 && rtp.payload_size() > 0 &&
      rtp.Ssrc() == remote_audio_ssrc_.load(std::memory_order_relaxed)) {
    const auto key = AudioPayloadKey(packet, rtp.Ssrc());
    if (key && !audio_packet_history_.accept(*key)) {
      // A delayed second copy must not reach NetEq/TWCC or renew payload
      // freshness. Authentication has already happened in the Veil channel.
      audio_duplicate_packets_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    auto previous = audio_payload_arrived_us_.load(std::memory_order_relaxed);
    while (previous < arrived_us &&
           !audio_payload_arrived_us_.compare_exchange_weak(
               previous, arrived_us, std::memory_order_relaxed)) {}
  }
  if (!is_video && audio_ingress_diagnostics_ &&
      audio_ingress_samples_.size() < audio_trace_capacity_) {
    audio_ingress_samples_.push_back({rtp.SequenceNumber(), rtp.Timestamp(),
        arrived_us, webrtc::TimeMicros(), rtp.payload_size()});
  }
  if (is_video) {
    if (audio_ingress_diagnostics_)
      video_loss_trace_.Rtp(packet, vssrc, 'd', webrtc::TimeMicros(), 0);
    // Video RTP uses the fixed 90 kHz clock. The audio path gets its clock from
    // the registered Opus codec, but nothing sets it for video on our custom
    // DeliverRtpPacket route, so the receive-statistics RTC_CHECK_GT(frequency,
    // 0) aborts (SIGABRT on the worker thread). Set it here.
    rtp.set_payload_type_frequency(webrtc::kVideoPayloadTypeFrequency);
  }
  receiver->DeliverRtpPacket(
      is_video ? webrtc::MediaType::VIDEO : webrtc::MediaType::AUDIO,
      std::move(rtp),
      /*undemuxable_packet_handler=*/
      [](const webrtc::RtpPacketReceived& /*parsed*/) {
        return false;  // drop packets we can't demux (no SSRC match)
      });
}

}  // namespace veil_media
