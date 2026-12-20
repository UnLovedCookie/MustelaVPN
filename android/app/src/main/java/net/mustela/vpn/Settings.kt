package net.mustela.vpn

import android.content.Context
import android.content.SharedPreferences

/** The app's choices, with the desktop app's defaults. */
class Settings(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("mustela", Context.MODE_PRIVATE)

    var provider: String
        get() = prefs.getString("provider", "auto")!!.takeIf { it in PROVIDERS } ?: "auto"
        set(value) = prefs.edit().putString("provider", value).apply()
    var autoRegion: String
        get() = prefs.getString("autoRegion", "auto")!!
        set(value) = prefs.edit().putString("autoRegion", value).apply()
    /** Automatic's protocol: "auto", "wireguard", "stealth" (WARP MASQUE here), "udp" or "tcp". */
    var autoProtocol: String
        get() = prefs.getString("autoProtocol", "auto")!!.takeIf { it in AUTO_PROTOCOLS } ?: "auto"
        set(value) = prefs.edit().putString("autoProtocol", value).apply()
    var riseupRegion: String
        get() = prefs.getString("region", "auto")!!
        set(value) = prefs.edit().putString("region", value).apply()
    var riseupProtocol: String
        get() = prefs.getString("riseupProtocol", "udp")!!.takeIf { it == "udp" || it == "tcp" } ?: "udp"
        set(value) = prefs.edit().putString("riseupProtocol", value).apply()
    var vpngateRegion: String
        get() = prefs.getString("vpngateRegion", "auto")!!
        set(value) = prefs.edit().putString("vpngateRegion", value).apply()
    var vpngateProtocol: String
        get() = prefs.getString("vpngateProtocol", "auto")!!.takeIf { it in listOf("auto", "udp", "tcp") } ?: "auto"
        set(value) = prefs.edit().putString("vpngateProtocol", value).apply()
    var protonRegion: String
        get() = prefs.getString("protonRegion", "auto")!!
        set(value) = prefs.edit().putString("protonRegion", value).apply()
    var windscribeRegion: String
        get() = prefs.getString("windscribeRegion", "auto")!!
        set(value) = prefs.edit().putString("windscribeRegion", value).apply()
    /** The region chosen for [provider]; WARP has none. */
    fun region(provider: String): String = when (provider) {
        "auto" -> autoRegion
        "riseup" -> riseupRegion
        "vpngate" -> vpngateRegion
        "proton" -> protonRegion
        "windscribe" -> windscribeRegion
        else -> "auto"
    }
    fun setRegion(provider: String, id: String) {
        when (provider) {
            "auto" -> autoRegion = id
            "riseup" -> riseupRegion = id
            "vpngate" -> vpngateRegion = id
            "proton" -> protonRegion = id
            "windscribe" -> windscribeRegion = id
        }
    }
    var warpMasque: Boolean
        get() = prefs.getBoolean("warpMasque", false)
        set(value) = prefs.edit().putBoolean("warpMasque", value).apply()
    /** "auto" (the fastest compatible resolver), a resolver provider, or
     *  "default" (the VPN provider's own resolver), as on the desktop. */
    var dnsProvider: String
        get() = prefs.getString("dnsProvider", null)?.takeIf { it in DNS_PROVIDERS }
            ?: prefs.getString("dnsProfile", null)?.takeIf { it in DNS_PROVIDERS }
            ?: "auto"
        set(value) = prefs.edit().putString("dnsProvider", value).apply()
    /** "auto" (DoH3, falling back to DoH2), "h3" or "doq". Older versions
     *  saved "h3" with a fallback switch; that is Automatic now. */
    var dnsProtocol: String
        get() {
            val saved = prefs.getString("dnsProtocol", null)
            if (saved in DNS_PROTOCOLS) return saved!!
            return when (prefs.getString("dnsMode", null)) {
                "doq" -> "doq"
                "h3" -> if (prefs.getBoolean("dnsFallback", true)) "auto" else "h3"
                else -> "auto"
            }
        }
        set(value) = prefs.edit().putString("dnsProtocol", value).apply()
    /** The filtering configuration saved for one provider, such as
     *  "quad9_unfiltered". Unknown or missing ones mean the provider's own id,
     *  its default; the library rejects an id it does not offer. */
    fun dnsConfiguration(provider: String = dnsProvider): String =
        prefs.getString("dnsConfiguration.$provider", null) ?: provider
    fun setDnsConfiguration(provider: String, id: String) =
        prefs.edit().putString("dnsConfiguration.$provider", id).apply()
    var killSwitch: Boolean
        get() = prefs.getBoolean("killSwitch", false)
        set(value) = prefs.edit().putBoolean("killSwitch", value).apply()
    /** Requests the app makes itself (provider setup, server lists) go
     *  through Tor, except GitHub's, which blocks Tor. */
    var torSetup: Boolean
        get() = prefs.getBoolean("torSetup", true)
        set(value) = prefs.edit().putBoolean("torSetup", value).apply()
    var riseupTcpFallback: Boolean
        get() = prefs.getBoolean("riseupTcpFallback", true)
        set(value) = prefs.edit().putBoolean("riseupTcpFallback", value).apply()
    var warpMasqueFallback: Boolean
        get() = prefs.getBoolean("warpMasqueFallback", true)
        set(value) = prefs.edit().putBoolean("warpMasqueFallback", value).apply()
    /** The desktop's "VPN protocol" choice for Riseup: "auto" is UDP that
     *  retries over TCP when UDP is blocked. */
    var riseupChoice: String
        get() = if (riseupProtocol == "udp" && riseupTcpFallback) "auto" else riseupProtocol
        set(value) {
            riseupProtocol = if (value == "tcp") "tcp" else "udp"
            riseupTcpFallback = value == "auto"
        }
    /** The same for WARP: "auto" is WireGuard that retries over MASQUE. */
    var warpChoice: String
        get() = if (warpMasque) "masque" else if (warpMasqueFallback) "auto" else "wireguard"
        set(value) {
            warpMasque = value == "masque"
            warpMasqueFallback = value == "auto"
        }
    /** The same for Proton: "auto" is WireGuard that retries over Stealth (WireGuard over TLS). */
    var protonChoice: String
        get() = prefs.getString("protonChoice", "auto")!!.takeIf { it in PROTON_PROTOCOLS } ?: "auto"
        set(value) = prefs.edit().putString("protonChoice", value).apply()
    var warpTermsAccepted: Boolean
        get() = prefs.getBoolean("warpTerms", false)
        set(value) = prefs.edit().putBoolean("warpTerms", value).apply()
    /** Connect whenever the app starts and whenever an internet connection comes up. */
    var autoConnect: Boolean
        get() = prefs.getBoolean("autoConnect", false)
        set(value) = prefs.edit().putBoolean("autoConnect", value).apply()
    /** Start Mustela VPN when the phone starts (it then applies the kill switch, and connects with [autoConnect]). */
    var startAtLogin: Boolean
        get() = prefs.getBoolean("startAtLogin", false)
        set(value) = prefs.edit().putBoolean("startAtLogin", value).apply()
    /** The user wants the VPN on; an always-on start or a reboot restores it. */
    var wanted: Boolean
        get() = prefs.getBoolean("wanted", false)
        set(value) = prefs.edit().putBoolean("wanted", value).apply()

    /** The desktop's DNS mode string: "default", or "<configuration>-<protocol>".
     *  Cloudflare offers no DoQ, so it uses Automatic there. */
    val dnsMode: String
        get() {
            if (dnsProvider == "default") return "default"
            val protocol = if (dnsProtocol == "doq" && dnsProvider == "cloudflare") "auto" else dnsProtocol
            return "${dnsConfiguration()}-$protocol"
        }

    /** The options string the library takes (see controller.rs). */
    fun options(provider: String = this.provider, riseupProtocol: String = this.riseupProtocol,
                masque: Boolean = warpMasque): String {
        val base = when (provider) {
            // Automatic's comparison picks the provider and region in the library (core/src/auto.rs).
            "auto" -> "$autoRegion/$autoProtocol"
            "riseup" -> "$riseupRegion/$riseupProtocol"
            "vpngate" -> "$vpngateRegion/$vpngateProtocol"
            "warp" -> if (masque) "endpoint/masque" else "endpoint/wireguard"
            // Proton enrolls a guest for its region on every connect; Windscribe's profile
            // was made for its region when the app signed in (see MainActivity.prepare).
            "proton" -> "$protonRegion/${if (protonChoice == "stealth") "stealth" else "wireguard"}"
            else -> "endpoint/wireguard"
        }
        return "$base/$dnsMode" + if (killSwitch) "/guard" else ""
    }

    companion object {
        val PROVIDERS = listOf("auto", "riseup", "vpngate", "warp", "proton", "windscribe")
        val PROTON_PROTOCOLS = listOf("auto", "wireguard", "stealth")
        val AUTO_PROTOCOLS = listOf("auto", "wireguard", "stealth", "udp", "tcp")
        val DNS_PROVIDERS = listOf("auto", "quad9", "adguard", "controld", "cloudflare", "default")
        val DNS_PROTOCOLS = listOf("auto", "h3", "doq")
    }
}
