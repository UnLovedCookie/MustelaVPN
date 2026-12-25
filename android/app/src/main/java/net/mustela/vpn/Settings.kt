package net.mustela.vpn

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONObject
import kotlin.properties.ReadOnlyProperty
import kotlin.properties.ReadWriteProperty
import kotlin.reflect.KProperty

/**
 * The app's choices, with the desktop app's defaults. Providers, protocols and
 * regions are saved as the ids the library uses (core/src/providers.rs), and
 * "auto" is the default everywhere.
 */
class Settings(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("mustela", Context.MODE_PRIVATE)

    init { migrate() }

    var provider by text("auto")
    fun region(provider: String = this.provider): String = get("${provider}Region")
    fun setRegion(id: String) = put("${provider}Region", id)
    /** The "VPN protocol" choice; "auto" lets the library move to another transport. */
    fun protocol(provider: String = this.provider): String = get("${provider}Protocol")
    fun setProtocol(id: String) = put("${provider}Protocol", id)

    /** "auto" (the fastest compatible resolver), a resolver provider, or
     *  "default" (the VPN provider's own resolver). */
    var dnsProvider by text("auto")
    var dnsProtocol by text("auto")
    /** The filtering configuration saved for the DNS provider, such as
     *  "quad9_unfiltered"; the provider's own id is its default. */
    var dnsConfiguration: String
        get() = get("dnsConfiguration.$dnsProvider", dnsProvider)
        set(value) = put("dnsConfiguration.$dnsProvider", value)

    /**
     * The app's own kill switch, on until 1.18.1. It keeps blocking traffic for whoever
     * had it on, until Android's is on or they turn it off (`moveKillSwitch` in MainActivity.kt).
     */
    var oldKillSwitch: Boolean
        get() = prefs.getBoolean(OLD_KILL_SWITCH, false)
        set(value) = turn(OLD_KILL_SWITCH, value)
    /** Requests the app makes itself (provider setup, server lists, updates) go through Tor. */
    val torSetup by switch()
    /** Connect whenever the app starts and whenever an internet connection comes up. */
    val autoConnect by switch()
    /** Install new releases while the phone is not in use (see [Updater]). */
    val autoUpdate by switch()
    /** The release that Android refused to install, which the automatic update leaves alone. */
    var failedUpdate by text("")
    /** The user wants the VPN on; an always-on start or a reboot restores it. */
    var wanted: Boolean
        get() = prefs.getBoolean("wanted", false)
        set(value) = turn("wanted", value)

    /** Whether one of the [switches] is on. */
    fun on(id: String): Boolean = prefs.getBoolean(id, defaults.optBoolean(id))
    fun turn(id: String, on: Boolean) = prefs.edit().putBoolean(id, on).apply()

    /** The DNS mode the library takes: "default", or "<configuration>-<protocol>"
     *  with a protocol this resolver offers. */
    val dnsMode: String
        get() = JSONObject(Native.request("dns_mode", dnsConfiguration, dnsProtocol)).getString("mode")

    /** The options string the library takes (see controller.rs). */
    fun options(): String = "${region()}/${protocol()}/$dnsMode"

    /** Tells the library which [switches] are on. */
    fun sendToLibrary() { Native.request("settings", (defaults.keys().asSequence() + OLD_KILL_SWITCH).filter(::on).joinToString(" "), "") }

    private fun get(key: String, default: String = "auto"): String = prefs.getString(key, null) ?: default
    private fun put(key: String, value: String) = prefs.edit().putString(key, value).apply()

    /** A setting saved under its property's name. */
    private fun text(default: String) = object : ReadWriteProperty<Settings, String> {
        override fun getValue(thisRef: Settings, property: KProperty<*>) = get(property.name, default)
        override fun setValue(thisRef: Settings, property: KProperty<*>, value: String) = put(property.name, value)
    }
    /** One of the [switches], whose id is the property's name. */
    private fun switch() = ReadOnlyProperty<Settings, Boolean> { _, property -> on(property.name) }

    companion object {
        private const val OLD_KILL_SWITCH = "killSwitch"
        private val table by lazy { JSONObject(Native.request("switches", "", "")) }
        /** Every on/off setting (core/src/switches.rs) and whether it starts out on. */
        private val defaults by lazy { table.getJSONObject("defaults") }
        /** The Settings page's switches, one list per card. A provider's own are on its card. */
        val switches: List<List<JSONObject>> by lazy {
            val cards = table.getJSONArray("cards")
            (0 until cards.length()).map { cards.getJSONArray(it).objects() }
        }
        /** The Tailscale page's switches. */
        val tailscale by lazy { table.getJSONArray("tailscale").objects() }
    }

    /** Up to 1.13.0 each provider's protocol was saved in its own way: once, bring those choices over. */
    private fun migrate() {
        if (prefs.contains("migrated")) return
        val edit = prefs.edit().putBoolean("migrated", true)
        prefs.getString("region", null)?.let { edit.putString("riseupRegion", it) }
        if (prefs.getString("riseupProtocol", "udp") == "udp" && prefs.getBoolean("riseupTcpFallback", true)) edit.putString("riseupProtocol", "auto")
        if (prefs.getBoolean("warpMasque", false)) edit.putString("warpProtocol", "masque")
        else if (!prefs.getBoolean("warpMasqueFallback", true)) edit.putString("warpProtocol", "wireguard")
        prefs.getString("protonChoice", null)?.let { edit.putString("protonProtocol", it) }
        if (!prefs.contains("dnsProvider")) prefs.getString("dnsProfile", null)?.let { edit.putString("dnsProvider", it) }
        if (!prefs.contains("dnsProtocol")) when (prefs.getString("dnsMode", null)) {
            "doq" -> edit.putString("dnsProtocol", "doq")
            "h3" -> if (!prefs.getBoolean("dnsFallback", true)) edit.putString("dnsProtocol", "h3")
        }
        listOf("region", "riseupTcpFallback", "warpMasque", "warpMasqueFallback", "protonChoice", "dnsProfile", "dnsMode", "dnsFallback")
            .forEach(edit::remove)
        edit.apply()
    }
}
