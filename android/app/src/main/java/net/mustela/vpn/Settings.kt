package net.mustela.vpn

import android.content.Context
import android.content.SharedPreferences

/** The app's choices, with the desktop app's defaults. */
class Settings(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("mustela", Context.MODE_PRIVATE)

    var provider: String
        get() = prefs.getString("provider", "riseup")!!.takeIf { it in PROVIDERS } ?: "riseup"
        set(value) = prefs.edit().putString("provider", value).apply()
    var riseupRegion: String
        get() = prefs.getString("region", "auto")!!
        set(value) = prefs.edit().putString("region", value).apply()
    var riseupProtocol: String
        get() = prefs.getString("riseupProtocol", "udp")!!.takeIf { it == "udp" || it == "tcp" } ?: "udp"
        set(value) = prefs.edit().putString("riseupProtocol", value).apply()
    var warpMasque: Boolean
        get() = prefs.getBoolean("warpMasque", false)
        set(value) = prefs.edit().putBoolean("warpMasque", value).apply()
    /** "default" (the provider's resolver), "quad9" or "adguard". */
    var dnsProvider: String
        get() = prefs.getString("dnsProfile", "quad9")!!.takeIf { it in DNS_PROVIDERS } ?: "quad9"
        set(value) = prefs.edit().putString("dnsProfile", value).apply()
    /** "h3" (DNS over HTTP/3) or "doq" (DNS over QUIC). */
    var dnsProtocol: String
        get() = prefs.getString("dnsMode", "h3")!!.takeIf { it == "h3" || it == "doq" } ?: "h3"
        set(value) = prefs.edit().putString("dnsMode", value).apply()
    /** Falls back to DNS over HTTP/2 with the same provider. */
    var dnsFallback: Boolean
        get() = prefs.getBoolean("dnsFallback", true)
        set(value) = prefs.edit().putBoolean("dnsFallback", value).apply()
    var killSwitch: Boolean
        get() = prefs.getBoolean("killSwitch", false)
        set(value) = prefs.edit().putBoolean("killSwitch", value).apply()
    /** With the kill switch on, setup requests go through Tor. */
    var torSetup: Boolean
        get() = prefs.getBoolean("torSetup", true)
        set(value) = prefs.edit().putBoolean("torSetup", value).apply()
    var riseupTcpFallback: Boolean
        get() = prefs.getBoolean("riseupTcpFallback", true)
        set(value) = prefs.edit().putBoolean("riseupTcpFallback", value).apply()
    var warpMasqueFallback: Boolean
        get() = prefs.getBoolean("warpMasqueFallback", true)
        set(value) = prefs.edit().putBoolean("warpMasqueFallback", value).apply()
    var warpTermsAccepted: Boolean
        get() = prefs.getBoolean("warpTerms", false)
        set(value) = prefs.edit().putBoolean("warpTerms", value).apply()
    /** The user wants the VPN on; an always-on start or a reboot restores it. */
    var wanted: Boolean
        get() = prefs.getBoolean("wanted", false)
        set(value) = prefs.edit().putBoolean("wanted", value).apply()

    val dnsMode: String
        get() = if (dnsProvider == "default") "default"
        else "$dnsProvider-$dnsProtocol" + if (dnsFallback) "-fallback" else ""

    /** The options string the library takes (see controller.rs). */
    fun options(provider: String = this.provider, riseupProtocol: String = this.riseupProtocol,
                masque: Boolean = warpMasque): String {
        val base = when (provider) {
            "riseup" -> "$riseupRegion/$riseupProtocol"
            "warp" -> if (masque) "endpoint/masque" else "endpoint/wireguard"
            else -> "endpoint/wireguard"
        }
        return "$base/$dnsMode" + if (killSwitch) "/guard" else ""
    }

    companion object {
        val PROVIDERS = listOf("riseup", "warp", "proton")
        val DNS_PROVIDERS = listOf("default", "quad9", "adguard")
    }
}
