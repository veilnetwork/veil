// Foreground-service control from Dart side (Epic 489.6).
//
// Problem: Android aggressively kills backgrounded processes after
// ~5-15 minutes.  Without a foreground service, the veil daemon
// embedded in the Flutter process stops receiving messages whenever
// the user backgrounds the app.
//
// Solution: a Kotlin foreground service ([`VeilDaemonService`])
// that displays a persistent notification.  Android treats services
// with visible notifications as "doing user-visible work" and leaves
// them alone.
//
// Lifecycle integration pattern for consumer apps:
//
// ```dart
// class _MyAppState extends State<MyApp> with WidgetsBindingObserver {
//   @override
//   void initState() {
//     super.initState();
//     WidgetsBinding.instance.addObserver(this);
//     VeilBackground.start(title: 'MyApp connected', text: 'Online via veil');
//   }
//
//   @override
//   void dispose() {
//     WidgetsBinding.instance.removeObserver(this);
//     VeilBackground.stop();  // user logged out / app exit
//     super.dispose();
//   }
//
//   @override
//   void didChangeAppLifecycleState(AppLifecycleState state) {
//     // When app goes to background, the foreground service keeps the
//     // process alive.  When user explicitly stops the daemon (logout),
//     // call VeilBackground.stop() so Android can reclaim the process.
//   }
// }
// ```
//
// Platform support: Android only.  iOS doesn't have an equivalent
// "stay alive forever" mechanism — it uses BGProcessingTask + push
// notifications instead (Epic 489.10).  Calling `start` on iOS / linux
// / macos / windows is a silent no-op so cross-platform code doesn't
// need a platform check.

import 'dart:io' show Platform;
import 'dart:typed_data' show Uint8List;

import 'package:flutter/services.dart' show MethodChannel;

const MethodChannel _channel = MethodChannel('veil_flutter/lifecycle');

/// Android foreground-service controls.
///
/// All methods are silent no-ops on platforms that don't have an
/// equivalent mechanism (iOS, Linux, macOS, Windows).  The class
/// itself (rather than top-level functions) groups them so consumers
/// can `VeilBackground.start(...)` rather than worrying about
/// import collisions.
class VeilBackground {
  VeilBackground._(); // not instantiable

  /// Permanently seal this process's daemon-service admission until the caller
  /// explicitly releases the returned owner. Late queued starts are fenced by
  /// generation even after release. This verifies foreground/wake-lock release,
  /// not destruction of the Android Service object, VPN or native node teardown.
  /// A host must keep its own erasure/recovery gate closed on any failure.
  static Future<VeilBackgroundRetirement> retire() async {
    if (!Platform.isAndroid) return VeilBackgroundRetirement._(null);
    final token =
        await _channel.invokeMethod<String>('retireBackgroundService');
    if (token == null || token.isEmpty || token.length > 64) {
      throw StateError('Background retirement unavailable');
    }
    return VeilBackgroundRetirement._(token);
  }

  /// Read-only operational flags/volume; no labels or settings payloads.
  /// A missing/older plugin is reported as unavailable by the caller.
  static Future<Map<Object?, Object?>?> diagnosticState() async {
    if (!Platform.isAndroid) return null;
    return _channel
        .invokeMapMethod<Object?, Object?>('diagnosticBackgroundState');
  }

  /// Start the foreground service.  Returns immediately; the service
  /// itself takes over keeping the process alive.
  ///
  /// [title] and [text] populate the persistent notification visible
  /// in the status bar.  When omitted, the plugin uses defaults
  /// suitable for a connection-maintaining service ("Veil running").
  /// [microphone] and [camera] must describe capture that is active now;
  /// Android 14+ rejects foreground-service media types when their runtime
  /// permission is absent or the corresponding device is disabled.
  ///
  /// Idempotent — calling start when the service is already running
  /// just refreshes the notification text.
  /// [callSession] scopes notification actions to this call instance. Hosts
  /// must validate it against their current call before applying an action.
  /// [keepNodeAlive] admits a same-process host to keep the node between
  /// windows. Set it only for the user's persistent background-node setting.
  static Future<void> start({
    String? title,
    String? text,
    bool hangupAction = false,
    String? callSession,
    bool ringing = false,
    bool microphone = false,
    bool camera = false,
    bool keepNodeAlive = false,
  }) async {
    if (!Platform.isAndroid) return;
    await _channel
        .invokeMethod<void>('startBackgroundService', <String, dynamic>{
      if (title != null) 'title': title,
      if (text != null) 'text': text,
      if (hangupAction) 'hangupAction': true,
      if (callSession != null) 'callSession': callSession,
      if (ringing) 'ringing': true,
      if (microphone) 'microphone': true,
      if (camera) 'camera': true,
      if (keepNodeAlive) 'keepNodeAlive': true,
    });
  }

  /// Update the call-only window from locally held contact data. Kept in the
  /// app process only: never a notification PendingIntent, URI, path or log.
  /// Late results for an ended/replaced session are rejected by the platform.
  static Future<bool> setCallPresentation({
    required String callSession,
    required String callerName,
    Uint8List? avatar,
  }) async {
    if (!Platform.isAndroid) return false;
    return await _channel.invokeMethod<bool>('setCallPresentation', {
          'callSession': callSession,
          'callerName': callerName,
          if (avatar != null) 'avatar': avatar,
        }) ??
        false;
  }

  /// Stop the foreground service.  Use this on explicit user
  /// "log out" / "go offline" actions.  After stop, Android may
  /// reclaim the process under memory pressure.
  ///
  /// No-op when the service isn't running OR the platform isn't Android.
  static Future<void> stop() async {
    if (!Platform.isAndroid) return;
    await _channel.invokeMethod<void>('stopBackgroundService');
  }

  /// Whether the app is exempt from battery optimisation (Doze). A foreground
  /// service is NOT enough on Doze + aggressive OEMs — without this exemption the
  /// OS still suspends the process when backgrounded, so the node stops receiving.
  /// True on non-Android (no such restriction) and pre-Android-6.
  static Future<bool> isIgnoringBatteryOptimizations() async {
    if (!Platform.isAndroid) return true;
    return await _channel
            .invokeMethod<bool>('isIgnoringBatteryOptimizations') ??
        true;
  }

  /// Show the system dialog asking the user to exempt the app from battery
  /// optimisation (so the foreground service is actually allowed to keep the
  /// process alive). No-op off Android.
  static Future<void> requestIgnoreBatteryOptimizations() async {
    if (!Platform.isAndroid) return;
    await _channel.invokeMethod<void>('requestIgnoreBatteryOptimizations');
  }

  /// Open this app's system details screen — where MIUI/HyperOS/OneUI hide the
  /// per-app "Autostart" + "No battery restrictions" knobs a foreground service
  /// still needs on those OEMs. No-op off Android.
  static Future<void> openBackgroundSettings() async {
    if (!Platform.isAndroid) return;
    await _channel.invokeMethod<void>('openBackgroundSettings');
  }
}

/// Retain through an enclosing operation's retry/lost reply. This object is a
/// daemon admission owner, never authorization to erase a profile or OS keys.
class VeilBackgroundRetirement {
  VeilBackgroundRetirement._(this._token);
  final String? _token;

  Future<void> verifyReleasedResources() async {
    final token = _token;
    if (token == null) return;
    final verified = await _channel.invokeMethod<bool>(
      'verifyBackgroundRetirement',
      {'token': token},
    );
    if (verified != true) throw StateError('Background retirement unverified');
  }

  /// The host calls this only after its enclosing native release protocol and
  /// fresh lifetime handoff. It does not start the daemon; a new explicit start
  /// is required. Repeating a lost successful reply cannot release a new owner.
  Future<void> releaseAdmission() async {
    final token = _token;
    if (token == null) return;
    await _channel
        .invokeMethod<void>('releaseBackgroundRetirement', {'token': token});
  }
}
