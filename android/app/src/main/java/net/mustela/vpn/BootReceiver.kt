package net.mustela.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService

/**
 * Brings the VPN back after the phone restarts, or after an app update
 * stopped it, when it was on before: without this nothing would protect
 * the phone until the app was opened. Android's always-on VPN, when the
 * user turns it on, starts the service by itself as well.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED && intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        if (intent.action == Intent.ACTION_MY_PACKAGE_REPLACED) Updater.announce(context)
        Updater.schedule(context)
        val settings = Settings(context)
        // The callbacks do not survive a restart.
        if (settings.autoConnect) AutoConnect.apply(context)
        if (MustelaVpnService.running) return
        // Only with the VPN permission still granted; a broadcast cannot ask.
        if (VpnService.prepare(context) != null) return
        when {
            settings.wanted || (settings.autoConnect && settings.startAtLogin) -> MustelaVpnService.start(context, MustelaVpnService.ACTION_CONNECT)
            // Without connecting, the kill switch still blocks traffic, as it did before the restart.
            settings.startAtLogin || settings.killSwitch -> MustelaVpnService.start(context, MustelaVpnService.ACTION_SETTINGS)
        }
    }
}
