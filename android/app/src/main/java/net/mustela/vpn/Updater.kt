package net.mustela.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import android.util.Log
import android.widget.Toast
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

private const val TAG = "MustelaVPN"

/**
 * App updates. The library finds the release and downloads its APK, checked
 * against Mustela's signature (core/src/release.rs); Android then installs it.
 * Android stops the app for that, so the automatic update runs while the phone
 * is not in use, and [BootReceiver] brings the VPN back after it.
 *
 * Android 12 and later let an app update itself without asking. Before that,
 * or when Android wants to ask anyway, a notification opens its question.
 */
object Updater {
    private const val JOB = 1
    private const val CHANNEL = "updates"
    private const val NOTIFICATION = 3
    const val RELEASE = "release"

    /** Starts or stops the automatic updates to match the setting. Safe to call again. */
    fun schedule(context: Context) {
        val jobs = context.getSystemService(JobScheduler::class.java)
        if (!Settings(context).autoUpdate) return jobs.cancel(JOB)
        // Scheduling it again would start its wait over.
        if (jobs.getPendingJob(JOB) != null) return
        jobs.schedule(JobInfo.Builder(JOB, ComponentName(context, UpdateJob::class.java))
            .setPeriodic(TimeUnit.HOURS.toMillis(6))
            .setRequiresDeviceIdle(true)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setPersisted(true)
            .build())
    }

    /** The release newer than this app, or null. Blocks on the network, as [download] does. */
    fun newest(): String? = request("check_updates", "").getString("release").ifEmpty { null }

    fun download(release: String) = File(request("download_update", release).getString("path"))

    /**
     * Hands [apk] to Android, which stops this app and starts the new one's
     * [BootReceiver]. [UpdateReceiver] hears about anything else.
     * With [ask], Android asks the user first.
     */
    fun install(context: Context, release: String, apk: File, ask: Boolean) {
        val installer = context.packageManager.packageInstaller
        // Those still waiting for an answer.
        installer.mySessions.forEach { installer.abandonSession(it.sessionId) }
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        params.setAppPackageName(context.packageName)
        params.setSize(apk.length())
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) params.setRequireUserAction(
            if (ask) PackageInstaller.SessionParams.USER_ACTION_REQUIRED else PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        installer.openSession(installer.createSession(params)).use { session ->
            session.openWrite("mustela.apk", 0, apk.length()).use { output ->
                apk.inputStream().use { it.copyTo(output) }
                session.fsync(output)
            }
            // Android adds the result to this intent, so it must be mutable.
            session.commit(PendingIntent.getBroadcast(context, 0, Intent(context, UpdateReceiver::class.java).putExtra(RELEASE, release),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE).intentSender)
        }
    }

    /** After an update: removes the downloads and says which version is running. */
    fun finish(context: Context) {
        File(context.filesDir, "run/mustela-updates").deleteRecursively()
        val version = context.packageManager.getPackageInfo(context.packageName, 0).versionName
        val text = if (Settings(context).oldKillSwitch) R.string.update_moves_kill_switch else R.string.update_installed
        notify(context, context.getString(text, version), Intent(context, MainActivity::class.java))
    }

    fun notify(context: Context, text: String, open: Intent) {
        val manager = context.getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(CHANNEL, context.getString(R.string.updates), NotificationManager.IMPORTANCE_LOW))
        manager.notify(NOTIFICATION, Notification.Builder(context, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(context.getString(R.string.app_name))
            .setContentText(text)
            .setContentIntent(PendingIntent.getActivity(context, NOTIFICATION, open, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
            .setAutoCancel(true)
            // Android would fold it into the VPN's own notification, where a tap opens the app.
            .setGroup(CHANNEL)
            .build())
    }

    private fun request(action: String, release: String): JSONObject {
        val reply = JSONObject(Native.request(action, release, ""))
        check(reply.optBoolean("ok")) { reply.optString("message") }
        return reply
    }
}

/** The automatic update. A release that Android refused is left to the button in Settings. */
class UpdateJob : JobService() {
    @Volatile private var stopped = false

    override fun onStartJob(parameters: JobParameters): Boolean {
        thread(name = "mustela-update") {
            try { update() } catch (error: Exception) { Log.w(TAG, "Update failed: ${error.message}") }
            jobFinished(parameters, false)
        }
        return true
    }

    private fun update() {
        Native.ready(this)
        val release = Updater.newest() ?: return
        if (release == Settings(this).failedUpdate) return
        val apk = Updater.download(release)
        // Someone picked up the phone: next time.
        if (stopped) return
        Log.i(TAG, "Updating to $release")
        // The old kill switch cannot block while Android replaces the app.
        Updater.install(this, release, apk, ask = Settings(this).oldKillSwitch)
    }

    override fun onStopJob(parameters: JobParameters): Boolean {
        stopped = true
        return false
    }
}

/** What Android says about an installation that did not simply go ahead. */
class UpdateReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)) {
            PackageInstaller.STATUS_SUCCESS, PackageInstaller.STATUS_FAILURE_ABORTED -> {}
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                @Suppress("DEPRECATION")
                val question = intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT) ?: return
                if (MainActivity.visible) context.startActivity(question.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                else Updater.notify(context, context.getString(R.string.update_ready), question)
            }
            else -> {
                val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                Settings(context).failedUpdate = intent.getStringExtra(Updater.RELEASE) ?: ""
                Log.w(TAG, "Android did not install the update ($status): $message")
                if (MainActivity.visible) Toast.makeText(context, context.getString(R.string.update_failed, message), Toast.LENGTH_LONG).show()
            }
        }
    }
}
