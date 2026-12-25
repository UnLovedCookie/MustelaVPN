package net.mustela.vpn

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService

/**
 * Auto connect: connects when the app opens and after the phone restarts, as
 * soon as there is internet. The callback is registered with a PendingIntent, so
 * Android delivers it to [NetworkReceiver] even when this app is not running.
 * It does so once: Android drops the callback 5 s after it fires, and one
 * registered while online fires at once, so it cannot wait for the next network.
 */
object AutoConnect {
    private fun pending(context: Context) = PendingIntent.getBroadcast(context, 0,
        Intent(context, NetworkReceiver::class.java), PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE)

    /** Registers or removes the callback to match the setting. Safe to call again. */
    fun apply(context: Context) {
        val manager = context.getSystemService(ConnectivityManager::class.java)
        if (Settings(context).autoConnect) {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            manager.registerNetworkCallback(request, pending(context))
        } else {
            try { manager.unregisterNetworkCallback(pending(context)) } catch (_: IllegalArgumentException) { /* none was registered */ }
        }
    }

    /** Connects now unless the VPN is up or needs the user's permission first. */
    fun connect(context: Context) {
        if (MustelaVpnService.running || VpnService.prepare(context) != null) return
        MustelaVpnService.start(context, MustelaVpnService.ACTION_CONNECT)
    }
}

class NetworkReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (Settings(context).autoConnect) AutoConnect.connect(context)
    }
}
