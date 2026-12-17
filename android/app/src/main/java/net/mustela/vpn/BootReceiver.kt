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
        if (MustelaVpnService.running || !Settings(context).wanted) return
        // Only with the VPN permission still granted; a broadcast cannot ask.
        if (VpnService.prepare(context) != null) return
        MustelaVpnService.start(context, MustelaVpnService.ACTION_CONNECT)
    }
}
