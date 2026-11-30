// The runner includes the unchanged production FFI function in this fixture.
#include "veil_audio_output_selection.h"
#include <atomic>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>

namespace webrtc {
struct AudioDeviceModule {
  enum WindowsDeviceType { kDefaultDevice, kDefaultCommunicationDevice };
  bool playing = true;
  int current = 5;
  std::string fail;
  bool Playing() const { return playing; }
  bool refuse(const char* step) {
    if (fail != step) return false;
    fail.clear();
    return true;
  }
  int StopPlayout() {
    if (refuse("stop")) return -1;
    playing = false; return 0;
  }
  int SetPlayoutDevice(uint16_t index) {
    if (refuse("set")) return -1;
    current = index; return 0;
  }
  int SetPlayoutDevice(WindowsDeviceType role) {
    if (refuse("system default")) return -1;
    current = role == kDefaultDevice ? -1 : -2;
    return 0;
  }
  int InitPlayout() { return refuse("init") ? -1 : 0; }
  int StartPlayout() {
    if (refuse("start")) return -1;
    playing = true; return 0;
  }
};
}
struct State { std::shared_ptr<webrtc::AudioDeviceModule> adm; };
struct VeilMediaEngine {
  std::shared_ptr<State> ws;
  std::atomic<bool> audio_running{false};
  int playout_start_result = -1;
};
int g_chosen_playout = 5;
constexpr int VEIL_MEDIA_OK = 0;
constexpr int VEIL_MEDIA_ERR_ARG = -1;
constexpr int VEIL_MEDIA_ERR_DEVICE = -2;
template <class F> void run_on_adm_thread(F f) { f(); }
#define VEIL_MEDIA_HAVE_WEBRTC 1
// Exercise both policy branches on any host with the same simulated device.
#ifdef _WIN32
#undef _WIN32
#endif
#ifdef VEIL_TEST_WINDOWS_OUTPUT
#define _WIN32 1
#endif
#include "selected_output.inc"

int main() {
  int checks = 0, failures = 0;
  const auto check = [&](bool ok) { ++checks; if (!ok) ++failures; };
  for (const std::string stage : {"set", "init", "start", "stop", "none"}) {
    auto adm = std::make_shared<webrtc::AudioDeviceModule>();
    adm->fail = stage;
    VeilMediaEngine engine{std::make_shared<State>(State{adm})};
    g_chosen_playout = 5;
    const int result = veil_media_engine_select_audio_output(&engine, "2");
    const bool success = stage == "none";
    check(result == (success ? VEIL_MEDIA_OK : VEIL_MEDIA_ERR_DEVICE));
    check(adm->playing);
    check(adm->current == (success ? 2 : 5));
    check(g_chosen_playout == (success ? 2 : 5));
  }
  for (const int result : {-1, 0, 1}) {
    auto adm = std::make_shared<webrtc::AudioDeviceModule>();
    adm->playing = false;
    VeilMediaEngine engine{std::make_shared<State>(State{adm})};
    engine.audio_running.store(true);
    engine.playout_start_result = result;
    g_chosen_playout = 5;
    check(veil_media_engine_select_audio_output(&engine, "2") == VEIL_MEDIA_OK);
    check(adm->playing == (result != -1));
    check(adm->current == 2 && g_chosen_playout == 2);
  }
#ifdef VEIL_TEST_WINDOWS_OUTPUT
  {
    auto adm = std::make_shared<webrtc::AudioDeviceModule>();
    adm->playing = false;
    adm->fail = "system default";
    VeilMediaEngine engine{std::make_shared<State>(State{adm})};
    engine.audio_running.store(true);
    engine.playout_start_result = 1;
    g_chosen_playout = 5;
    check(veil_media_engine_select_audio_output(&engine, "system-default") ==
          VEIL_MEDIA_OK);
    check(adm->playing && adm->current == -2 && g_chosen_playout == -1);
  }
#endif
  std::cout << "ffi_checks=" << checks << " failures=" << failures << '\n';
  return failures ? 1 : 0;
}
