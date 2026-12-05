// Foreground service that keeps the Flutter process alive while the
// veil daemon needs to run in the background (Epic 489.6).
//
// Android aggressively kills backgrounded processes after ~5-15 min
// of being idle (varies by vendor — Xiaomi/Huawei more aggressive).
// A foreground service displays a persistent notification and signals
// the OS "this process is doing user-visible work — don't kill" —
// without it, the veil daemon embedded in the Flutter process
// disconnects whenever the screen turns off, and messages stop
// flowing.  With it, the daemon stays connected for hours / until
// the user explicitly stops it.
//
// The service itself does NO work in its run loop — it exists ONLY
// to keep the process alive.  The actual daemon lives in the Rust
// FFI library loaded into the Flutter process; pinning the process
// transitively pins all its threads and Rust-side state.
//
// Lifecycle (start path):
//   1. Dart calls `VeilClient.startBackgroundService()` via
//      MethodChannel.
//   2. Plugin Java/Kotlin invokes `startForegroundService(intent)`.
//   3. The OS creates the service; within 5 seconds it MUST call
//      `startForeground(notificationId, notification)` or the OS kills
//      it.  We do that immediately in `onCreate`.
//   4. Notification stays visible until `stopForeground + stopSelf`.
//
// Lifecycle (stop path):
//   1. Dart calls `VeilClient.stopBackgroundService()` (typically
//      from a logout / "go offline" UI action).
//   2. Plugin Kotlin sends ACTION_STOP intent → service unwinds.

package com.veil.veil_flutter

import android.app.Notification
import android.app.ActivityManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.Color
import android.os.Build
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.provider.Settings
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import java.util.UUID

class VeilDaemonService : Service() {

    companion object {
        const val ACTION_START = "com.veil.veil_flutter.action.START"
        const val ACTION_STOP  = "com.veil.veil_flutter.action.STOP"
        const val EXTRA_NOTIFICATION_TITLE = "notification_title"
        const val EXTRA_NOTIFICATION_TEXT  = "notification_text"
        const val EXTRA_HANGUP_ACTION = "hangup_action"
        const val EXTRA_RINGING = "ringing"
        const val EXTRA_MICROPHONE = "microphone"
        const val EXTRA_CAMERA = "camera"
        const val EXTRA_KEEP_NODE_ALIVE = "keep_node_alive"
        const val EXTRA_START_GENERATION = "start_generation"

        private const val CHANNEL_ID = "veil_daemon"
        private const val CALL_INCOMING_CHANNEL_ID = "veil_call_incoming_v2"
        private const val CALL_ONGOING_CHANNEL_ID = "veil_call_ongoing_v2"
        private const val CHANNEL_NAME = "Veil daemon"
        private const val CALL_INCOMING_CHANNEL_NAME = "Incoming xVeil calls"
        private const val CALL_ONGOING_CHANNEL_NAME = "Ongoing xVeil calls"
        private const val NOTIFICATION_ID = 0xfee1
        private const val INCOMING_NOTIFICATION_ID = 0xfee6
        private const val WAKE_LOCK_TAG = "veil:daemon"
        private const val APP_ACTION_HANGUP = "network.veil.xveil.action.HANGUP_CALL"
        private const val APP_ACTION_ACCEPT = "network.veil.xveil.action.ACCEPT_CALL"
        private const val TAG = "VeilDaemonService"
        // Same-process, read-only diagnostics; never expose notification text.
        // Retain a failed cleanup owner rather than losing a live wake lock
        // when onDestroy throws or a later instance is created. Main-thread only.
        private val instances = mutableSetOf<VeilDaemonService>()
        private val nodeStopListeners = mutableSetOf<() -> Unit>()
        private val retirement = DaemonRetirementGate { UUID.randomUUID().toString() }

        /** Report the policy for the same channel used to post incoming calls. */
        fun incomingNotificationStatus(context: Context): String? {
            return try {
                if (!NotificationManagerCompat.from(context).areNotificationsEnabled()) {
                    return "appBlocked"
                }
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return "enabled"
                val manager = context.getSystemService(NotificationManager::class.java) ?: return null
                // Before the first call, ensureChannel will create it with HIGH importance.
                val importance = manager.getNotificationChannel(CALL_INCOMING_CHANNEL_ID)?.importance
                    ?: return "enabled"
                when {
                    importance == NotificationManager.IMPORTANCE_NONE -> "channelBlocked"
                    importance < NotificationManager.IMPORTANCE_HIGH -> "channelReduced"
                    else -> "enabled"
                }
            } catch (_: RuntimeException) {
                null
            }
        }

        fun incomingNotificationSettings(context: Context): Intent {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                return Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    android.net.Uri.parse("package:${context.packageName}"))
            }
            val channelExists = try {
                NotificationManagerCompat.from(context).areNotificationsEnabled() &&
                    context.getSystemService(NotificationManager::class.java)
                        ?.getNotificationChannel(CALL_INCOMING_CHANNEL_ID) != null
            } catch (_: RuntimeException) {
                false
            }
            return if (channelExists) {
                Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
                    .putExtra(Settings.EXTRA_CHANNEL_ID, CALL_INCOMING_CHANNEL_ID)
            } else {
                Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName)
            }
        }

        fun diagnosticState(): Map<String, Boolean> = mapOf(
            "serviceForeground" to instances.any { it.foregroundActive || it.foregroundUncertain },
            "wakeLockHeld" to instances.any { it.wakeLock?.isHeld == true },
            "nodeRetentionActive" to keepsNodeAlive(),
        )

        private fun requireMainThread() {
            check(Looper.myLooper() == Looper.getMainLooper()) { "background thread unavailable" }
        }

        fun keepsNodeAlive(): Boolean {
            requireMainThread()
            return retirement.allowsStart() && instances.any {
                it.keepsNodeAlive && it.foregroundActive && !it.foregroundUncertain
            }
        }

        /** Register while a host is detached. Callbacks run on the main thread. */
        fun onNodeKeepaliveStopped(listener: () -> Unit): () -> Unit {
            requireMainThread()
            nodeStopListeners.add(listener)
            return {
                requireMainThread()
                nodeStopListeners.remove(listener)
            }
        }

        fun startTicket(): Long? {
            requireMainThread()
            return retirement.startTicket()
        }

        fun commandGeneration(): Long {
            requireMainThread()
            return retirement.commandGeneration()
        }

        /** Seals late START/sticky callbacks before touching resources. It
         * confirms released resources, not completion of Android onDestroy.
         */
        fun retire(context: Context): String {
            requireMainThread()
            val token = retirement.begin()
            for (instance in instances.toList()) instance.stopOwnedResources()
            // A queued start can have prepared presentation before any service
            // instance was created. Clear it while all starts are sealed.
            context.getSystemService(NotificationManager::class.java).cancel(INCOMING_NOTIFICATION_ID)
            CallScreenActivity.clear()
            CallActionCapability.revokeAll()
            context.stopService(Intent(context, VeilDaemonService::class.java))
            verifyRetirement(context, token)
            return token
        }

        private fun retirementResources(context: Context): Pair<Boolean, Boolean> {
            val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                ?: error("background observation unavailable")
            // O+ reports this application's own services. No labels, addresses
            // or component list crosses the channel. Failure is never absence.
            @Suppress("DEPRECATION")
            val running = manager.getRunningServices(Int.MAX_VALUE)
                ?: error("background observation unavailable")
            val osForeground = running.any {
                it.service.packageName == context.packageName &&
                    it.service.className == VeilDaemonService::class.java.name && it.foreground
            }
            return Pair(osForeground || instances.any { it.foregroundActive || it.foregroundUncertain },
                instances.any { it.wakeLock?.isHeld == true })
        }

        fun verifyRetirement(context: Context, token: String) {
            requireMainThread()
            val (foreground, wakeLock) = retirementResources(context)
            retirement.confirm(token, foreground, wakeLock)
        }

        fun releaseRetirement(context: Context, token: String) {
            requireMainThread()
            val (foreground, wakeLock) = retirementResources(context)
            retirement.resume(token, foreground, wakeLock)
        }
    }

    // Partial wake lock held for the service's lifetime. A foreground service
    // stops the process being KILLED, but under Doze (screen off, stationary)
    // the CPU is still suspended between maintenance windows — so the daemon's
    // socket keepalive and the onion circuit heartbeat timers stop firing and
    // the first-hop TCP dies, stalling inbound messages until the next wake.
    // A PARTIAL_WAKE_LOCK keeps the CPU (not the screen) running so those timers
    // fire on schedule and the connection stays warm. Costs battery — which is
    // exactly why the whole background service is opt-in.
    private var wakeLock: PowerManager.WakeLock? = null
    private var foregroundActive = false
    private var foregroundUncertain = false
    private var keepsNodeAlive = false
    private var incomingSession: String? = null

    override fun onCreate() {
        super.onCreate()
        instances.add(this)
        if (!retirement.allowsStart()) {
            stopSelf()
            return
        }
        ensureChannel()
        // Promotion occurs immediately in the admitted onStartCommand, still
        // within Android's foreground-start deadline. Creating an object for a
        // stale queued intent must not publish a new foreground notification.
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val ticket = if (intent?.hasExtra(EXTRA_START_GENERATION) == true)
            intent.getLongExtra(EXTRA_START_GENERATION, -1L) else null
        val admitted = if (intent?.action == ACTION_STOP)
            retirement.matchesGeneration(ticket)
        else retirement.acceptStart(ticket, sticky = intent?.action == null)
        if (!admitted) {
            // A delayed old START cannot tear down an already admitted new
            // generation's live notification or wake lock.
            if (retirement.allowsStart() && (foregroundActive || wakeLock?.isHeld == true)) {
                return START_STICKY
            }
            if (foregroundActive || foregroundUncertain || wakeLock?.isHeld == true) {
                stopOwnedResources()
            }
            stopSelf()
            return START_NOT_STICKY
        }
        when (intent?.action) {
            ACTION_STOP -> {
                stopOwnedResources()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                val title = intent?.getStringExtra(EXTRA_NOTIFICATION_TITLE)
                    ?: getString(R.string.veil_default_title)
                val text = intent?.getStringExtra(EXTRA_NOTIFICATION_TEXT)
                val hangupAction = intent?.getBooleanExtra(EXTRA_HANGUP_ACTION, false) ?: false
                val callSession = intent?.getStringExtra(CallActionCapability.EXTRA_CALL_SESSION)
                val ringing = intent?.getBooleanExtra(EXTRA_RINGING, false) ?: false
                val microphone = intent?.getBooleanExtra(EXTRA_MICROPHONE, false) ?: false
                val camera = intent?.getBooleanExtra(EXTRA_CAMERA, false) ?: false
                val manager = getSystemService(NotificationManager::class.java)
                if (ringing && hangupAction && callSession != null) {
                    // SystemUI evaluates fullScreenIntent when an alert is
                    // ADDED. Promoting the existing daemon notification is
                    // merely an update and can leave a locked phone ringing
                    // without opening a call surface. Give each call its own
                    // alert lifecycle, separate from foreground retention.
                    startForegroundCompat(
                        buildNotification(getString(R.string.veil_default_title), null),
                        microphone = microphone, camera = camera,
                    )
                    if (foregroundActive) {
                        if (incomingSession != callSession) manager.cancel(INCOMING_NOTIFICATION_ID)
                        incomingSession = callSession
                        manager.notify(INCOMING_NOTIFICATION_ID,
                            buildNotification(title, text, true, true, callSession))
                    }
                } else {
                    manager.cancel(INCOMING_NOTIFICATION_ID)
                    incomingSession = null
                    if (!hangupAction) CallScreenActivity.clear()
                    startForegroundCompat(
                        buildNotification(title, text, hangupAction, false, callSession),
                        microphone = microphone, camera = camera,
                    )
                }
                acquireWakeLock()
                if (intent?.getBooleanExtra(EXTRA_KEEP_NODE_ALIVE, false) == true &&
                        !hangupAction && foregroundActive && !foregroundUncertain) {
                    keepsNodeAlive = true
                }
            }
        }
        // START_STICKY: if the OS kills us under memory pressure,
        // re-create the service on next available opportunity.  Persistent-
        // by-design for a P2P connection-maintaining service.
        return START_STICKY
    }

    override fun onDestroy() {
        try {
            // Retirement already cleaned this owner. Its delayed destruction
            // must not revoke the replacement generation's call presentation.
            if (foregroundActive || foregroundUncertain || wakeLock?.isHeld == true) {
                stopOwnedResources()
            }
            instances.remove(this) // Only confirmed cleanup releases ownership.
        } finally {
            super.onDestroy()
        }
    }

    private fun stopOwnedResources() {
        val wasKeepingNode = keepsNodeAlive
        keepsNodeAlive = false
        try {
            releaseWakeLock()
            stopForegroundCompat()
        } finally {
            if (wasKeepingNode && !Companion.keepsNodeAlive()) {
                nodeStopListeners.toList().forEach { it() }
            }
        }
    }

    private fun acquireWakeLock() {
        if (wakeLock?.isHeld == true) return
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WAKE_LOCK_TAG).apply {
            setReferenceCounted(false)
            acquire() // released explicitly on ACTION_STOP / onDestroy
        }
    }

    private fun releaseWakeLock() {
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
    }

    override fun onBind(intent: Intent?): IBinder? = null  // not bind-API'd

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val mgr = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val channel = NotificationChannel(
                CHANNEL_ID, CHANNEL_NAME, NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Keeps veil daemon connected while the app is in the background."
                setShowBadge(false)
                setSound(null, null)
                enableVibration(false)
            }
            mgr.createNotificationChannel(channel)
            val incomingChannel = NotificationChannel(
                CALL_INCOMING_CHANNEL_ID,
                CALL_INCOMING_CHANNEL_NAME,
                NotificationManager.IMPORTANCE_HIGH,
            ).apply {
                description = "Ringing xVeil calls."
                setShowBadge(false)
                setSound(Settings.System.DEFAULT_RINGTONE_URI, null)
                enableVibration(true)
            }
            mgr.createNotificationChannel(incomingChannel)
            val ongoingChannel = NotificationChannel(
                CALL_ONGOING_CHANNEL_ID,
                CALL_ONGOING_CHANNEL_NAME,
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Current xVeil call controls."
                setShowBadge(false)
                setSound(null, null)
                enableVibration(false)
            }
            mgr.createNotificationChannel(ongoingChannel)
        }
    }

    private fun buildNotification(
        title: String,
        text: String?,
        hangupAction: Boolean = false,
        ringing: Boolean = false,
        callSession: String? = null,
    ): Notification {
        val openIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }
        val openPendingIntent = openIntent?.let {
            PendingIntent.getActivity(
                this,
                0xfee2,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }
        val channelId = when {
            ringing -> CALL_INCOMING_CHANNEL_ID
            hangupAction -> CALL_ONGOING_CHANNEL_ID
            else -> CHANNEL_ID
        }
        var screenAnswer: Intent? = null
        var screenEnd: Intent? = null
        val builder = NotificationCompat.Builder(this, channelId)
            .setContentTitle(title)
            .setSmallIcon(R.drawable.veil_notification_icon)
            .setOngoing(true)  // user can't swipe-dismiss
            .setShowWhen(false)
            .setPriority(if (ringing) NotificationCompat.PRIORITY_MAX else NotificationCompat.PRIORITY_HIGH)
            .setCategory(if (hangupAction) NotificationCompat.CATEGORY_CALL else NotificationCompat.CATEGORY_SERVICE)
            .setColor(Color.RED)
            .setContentIntent(openPendingIntent)
        if (text != null) builder.setContentText(text)
        if (hangupAction && openIntent != null) {
            val scopedCallIntent = Intent(openIntent).apply {
                // PendingIntent identity ignores extras. Without a distinct
                // category, UPDATE_CURRENT can rewrite an old call's button
                // with the next call's token/session before it is delivered.
                // A category avoids introducing a navigable deep-link URI.
                if (callSession != null) {
                    addCategory("com.veil.veil_flutter.CALL_SESSION.$callSession")
                }
            }
            if (ringing) {
                val acceptIntent = Intent(scopedCallIntent).apply {
                    action = APP_ACTION_ACCEPT
                    putExtra(CallActionCapability.EXTRA_CALL_ACTION, "accept")
                    putExtra(CallActionCapability.EXTRA_CALL_SESSION, callSession)
                    // Without this the extra above is a request any installed
                    // app can make of the exported launcher activity. See
                    // CallActionCapability.
                    putExtra(
                        CallActionCapability.EXTRA_CALL_TOKEN,
                        CallActionCapability.mint("accept", callSession),
                    )
                }
                screenAnswer = acceptIntent
                val acceptPendingIntent = PendingIntent.getActivity(
                    this,
                    0xfee4,
                    acceptIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                builder.addAction(
                    R.drawable.veil_notification_icon,
                    "Answer",
                    acceptPendingIntent,
                )
            }
            val endIntent = Intent(scopedCallIntent).apply {
                action = APP_ACTION_HANGUP
                putExtra(CallActionCapability.EXTRA_CALL_ACTION, "hangup")
                putExtra(CallActionCapability.EXTRA_CALL_SESSION, callSession)
                putExtra(
                    CallActionCapability.EXTRA_CALL_TOKEN,
                    CallActionCapability.mint("hangup", callSession),
                )
            }
            screenEnd = endIntent
            val endPendingIntent = PendingIntent.getActivity(
                this,
                0xfee3,
                endIntent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.addAction(
                R.drawable.veil_notification_icon,
                "End call",
                endPendingIntent,
            )
        }
        if (hangupAction) CallScreenActivity.update(callSession, ringing, screenAnswer, screenEnd, text, title)
        if (ringing && callSession != null && screenEnd != null && CallScreenActivity.hasHost()) {
            val screen = PendingIntent.getActivity(
                this, 0xfee5, CallScreenActivity.intent(this, callSession),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.setContentIntent(screen)
            builder.setOnlyAlertOnce(true)
            // Android 14+ can revoke this special access independently of
            // POST_NOTIFICATIONS. Keep the ordinary actionable alert if denied.
            if (CallScreenActivity.fullScreenAllowed(this)) {
                builder.setFullScreenIntent(screen, true)
            }
        } else if (ringing && openPendingIntent != null && CallScreenActivity.fullScreenAllowed(this)) {
            // SDK consumers without a call-only Host keep their own UI.
            builder.setFullScreenIntent(openPendingIntent, true)
        }
        return builder.build()
    }

    private fun startForegroundCompat(
        notification: Notification,
        microphone: Boolean,
        camera: Boolean,
    ) {
        foregroundUncertain = true
        try {
            startForegroundOrThrow(notification, microphone, camera)
            foregroundActive = true
            foregroundUncertain = false
        } catch (refused: IllegalStateException) {
            // ForegroundServiceStartNotAllowedException, from Android 12. It
            // extends IllegalStateException and is NOT a SecurityException, so
            // the media-type catch below never saw it and it escaped out of
            // onCreate — which kills the whole process, not just the service:
            //
            //   ForegroundServiceStartNotAllowedException: Service.startForeground()
            //   not allowed due to mAllowStartForeground false
            //     at VeilDaemonService.startForegroundCompat(VeilDaemonService.kt:287)
            //     at VeilDaemonService.onCreate(VeilDaemonService.kt:92)
            //
            // Observed on a phone doing nothing unusual: unlock the app once
            // its screen has switched off and the app vanishes, with no crash
            // dialog and nothing in the app's own log — it is gone before it
            // can write one. The comment on the catch below already says a
            // rejected foreground start "must degrade to process/network
            // retention, never crash the entire application"; that was the
            // right rule and this is the case it did not cover.
            //
            // stopSelf rather than carrying on: a service that cannot go
            // foreground will be killed by the platform anyway, and the app
            // survives to say the background node is not running.
            Log.w(TAG, "Foreground start refused by the platform; the background node will not run", refused)
            stopSelf()
        }
    }

    private fun startForegroundOrThrow(
        notification: Notification,
        microphone: Boolean,
        camera: Boolean,
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            // Android 14+ requires a foregroundServiceType matching
            // the service's actual purpose.  REMOTE_MESSAGING fits
            // veil's use case (continuously receive messages over
            // the internet for messaging apps) — gives us latitude
            // to maintain network connections in the background
            // without the user-visible CONNECTED_DEVICE / DATA_SYNC
            // restrictions.
            var type = ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING
            if (microphone) type = type or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            if (camera) type = type or ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA
            try {
                startForeground(NOTIFICATION_ID, notification, type)
            } catch (error: SecurityException) {
                // Runtime capture permissions and Android's foreground-only
                // eligibility can change while a call is entering PiP.  A
                // rejected media type must degrade to process/network
                // retention, never crash the entire application.
                Log.w(TAG, "Media foreground-service type rejected; using remoteMessaging", error)
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING,
                )
            }
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        getSystemService(NotificationManager::class.java).cancel(INCOMING_NOTIFICATION_ID)
        incomingSession = null
        CallScreenActivity.clear()
        // The notification carrying the accept / hangup buttons is going away,
        // so the capabilities it handed out must go with it. Without this a
        // PendingIntent the system still holds — or one already delivered and
        // re-delivered — could act on a call that has ended.
        CallActionCapability.revokeAll()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
        foregroundActive = false
        foregroundUncertain = false
    }
}
