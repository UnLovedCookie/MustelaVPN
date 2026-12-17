package net.mustela.vpn

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Typeface
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings as SystemSettings
import android.text.method.ScrollingMovementMethod
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.AdapterView
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.Switch
import android.widget.TextView
import org.json.JSONObject
import java.util.concurrent.Executors

/**
 * The app's single screen: status and the connect button, then the same
 * choices as the desktop app. Changing a connection setting while
 * connected reconnects with it, as the desktop app does.
 */
class MainActivity : Activity() {
    private companion object {
        const val REQUEST_VPN = 1
        const val REQUEST_PROFILE = 2
        const val REQUEST_NOTIFICATIONS = 3
        const val MAX_PROFILE = 16 * 1024
        /** States in which a tunnel is up or on its way up. */
        val ACTIVE_STATES = setOf("connected", "connecting", "reconnecting")
    }

    private lateinit var settings: Settings
    private val main = Handler(Looper.getMainLooper())
    private val background = Executors.newSingleThreadExecutor()
    private var state = "disconnected"
    private var busy = false

    private lateinit var status: TextView
    private lateinit var detail: TextView
    private lateinit var power: Button
    private lateinit var riseupOptions: LinearLayout
    private lateinit var warpOptions: LinearLayout
    private lateinit var protonOptions: LinearLayout
    private lateinit var protonState: TextView
    private lateinit var regions: Spinner
    private lateinit var dnsOptions: LinearLayout
    private lateinit var dnsProtocols: RadioGroup
    private lateinit var dnsFiltering: LinearLayout
    private lateinit var torSwitch: Switch
    private var regionIds = listOf("auto")

    private val poll = object : Runnable {
        override fun run() {
            refresh()
            main.postDelayed(this, 2000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        settings = Settings(this)
        Native.ready(this)
        setContentView(build())
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        }
        loadRegions()
    }

    override fun onResume() {
        super.onResume()
        main.post(poll)
    }

    override fun onPause() {
        main.removeCallbacks(poll)
        super.onPause()
    }

    override fun onDestroy() {
        background.shutdown()
        super.onDestroy()
    }

    // Layout -----------------------------------------------------------------

    private fun dp(value: Int) = (value * resources.displayMetrics.density).toInt()

    private fun heading(text: Int) = TextView(this).apply {
        setText(text)
        setTypeface(typeface, Typeface.BOLD)
        textSize = 16f
        setPadding(0, dp(20), 0, dp(6))
    }

    private fun note(text: Int) = TextView(this).apply {
        setText(text)
        textSize = 13f
        alpha = 0.75f
        setPadding(0, dp(2), 0, dp(6))
    }

    private fun label(text: Int) = TextView(this).apply {
        setText(text)
        textSize = 14f
        setPadding(0, dp(8), 0, dp(2))
    }

    private fun toggle(text: Int, checked: Boolean, changed: (Boolean) -> Unit) = Switch(this).apply {
        setText(text)
        isChecked = checked
        setPadding(0, dp(8), 0, dp(8))
        setOnCheckedChangeListener { _, value -> changed(value) }
    }

    private fun choice(labels: List<Int>, values: List<String>, selected: String, changed: (String) -> Unit) =
        RadioGroup(this).apply {
            orientation = RadioGroup.HORIZONTAL
            val current = if (selected in values) selected else values.first()
            labels.zip(values).forEach { (label, value) ->
                addView(RadioButton(this@MainActivity).apply {
                    id = View.generateViewId()
                    setText(label)
                    tag = value
                    isChecked = value == current
                    setPadding(0, 0, dp(12), 0)
                })
            }
            setOnCheckedChangeListener { group, id -> changed(group.findViewById<View>(id).tag as String) }
        }

    private fun spinner(labels: List<String>, selected: Int, changed: (Int) -> Unit) = Spinner(this).apply {
        adapter = ArrayAdapter(this@MainActivity, android.R.layout.simple_spinner_dropdown_item, labels)
        setSelection(selected.coerceIn(0, (labels.size - 1).coerceAtLeast(0)), false)
        onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
            override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) = changed(position)
            override fun onNothingSelected(parent: AdapterView<*>?) {}
        }
    }

    private fun build(): View {
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(32))
        }
        column.addView(TextView(this).apply {
            setText(R.string.app_name)
            textSize = 24f
            setTypeface(typeface, Typeface.BOLD)
        })
        status = TextView(this).apply { textSize = 18f; setPadding(0, dp(12), 0, 0) }
        detail = TextView(this).apply { textSize = 14f; alpha = 0.8f; setPadding(0, dp(4), 0, dp(12)) }
        power = Button(this).apply { setOnClickListener { onPower() } }
        column.addView(status)
        column.addView(detail)
        column.addView(power, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(56)))

        column.addView(heading(R.string.heading_provider))
        column.addView(choice(listOf(R.string.provider_riseup, R.string.provider_warp, R.string.provider_proton),
            Settings.PROVIDERS, settings.provider) { value -> settings.provider = value; showProvider(); changed() })

        riseupOptions = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        riseupOptions.addView(choice(listOf(R.string.protocol_udp, R.string.protocol_tcp), listOf("udp", "tcp"),
            settings.riseupProtocol) { value -> settings.riseupProtocol = value; loadRegions(); changed() })
        regions = spinner(listOf(getString(R.string.region_auto)), 0) {}
        riseupOptions.addView(regions)
        riseupOptions.addView(toggle(R.string.riseup_tcp_fallback, settings.riseupTcpFallback) { settings.riseupTcpFallback = it })
        column.addView(riseupOptions)

        warpOptions = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        warpOptions.addView(choice(listOf(R.string.transport_wireguard, R.string.transport_masque), listOf("wireguard", "masque"),
            if (settings.warpMasque) "masque" else "wireguard") { value -> settings.warpMasque = value == "masque"; changed() })
        warpOptions.addView(toggle(R.string.warp_masque_fallback, settings.warpMasqueFallback) { settings.warpMasqueFallback = it })
        warpOptions.addView(note(R.string.warp_note))
        column.addView(warpOptions)

        protonOptions = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        protonState = TextView(this).apply { setPadding(0, dp(4), 0, dp(4)) }
        protonOptions.addView(protonState)
        protonOptions.addView(Button(this).apply {
            setText(R.string.proton_import)
            setOnClickListener {
                startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                    .setType("*/*"), REQUEST_PROFILE)
            }
        })
        protonOptions.addView(note(R.string.proton_note))
        column.addView(protonOptions)

        column.addView(heading(R.string.heading_dns))
        val dnsLabels = listOf(R.string.dns_auto, R.string.dns_quad9, R.string.dns_adguard, R.string.dns_controld,
            R.string.dns_cloudflare, R.string.dns_provider).map(::getString)
        column.addView(spinner(dnsLabels, Settings.DNS_PROVIDERS.indexOf(settings.dnsProvider)) { index ->
            val value = Settings.DNS_PROVIDERS[index]
            if (value != settings.dnsProvider) { settings.dnsProvider = value; showDns(); changed() }
        })
        dnsOptions = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        dnsOptions.addView(label(R.string.dns_protocol))
        dnsProtocols = choice(listOf(R.string.dns_protocol_auto, R.string.dns_h3, R.string.dns_doq),
            Settings.DNS_PROTOCOLS, settings.dnsProtocol) { value ->
            if (value != settings.dnsProtocol) { settings.dnsProtocol = value; changed() }
        }
        dnsOptions.addView(dnsProtocols)
        dnsOptions.addView(label(R.string.dns_filtering))
        dnsFiltering = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        dnsOptions.addView(dnsFiltering)
        dnsOptions.addView(note(R.string.dns_note))
        column.addView(dnsOptions)

        column.addView(heading(R.string.heading_protection))
        column.addView(toggle(R.string.kill_switch, settings.killSwitch) { value ->
            settings.killSwitch = value
            if (state == "disconnected" && !settings.wanted) {
                // Applies at once: blocks now, or stops blocking.
                if (value) requestVpn { MustelaVpnService.start(this, MustelaVpnService.ACTION_SETTINGS) }
                else MustelaVpnService.start(this, MustelaVpnService.ACTION_SETTINGS)
            } else changed()
        })
        column.addView(note(R.string.kill_switch_note))
        torSwitch = toggle(R.string.tor_setup, settings.torSetup) { settings.torSetup = it; changed() }
        column.addView(torSwitch)
        column.addView(note(R.string.tor_setup_note))
        column.addView(note(R.string.always_on_note))
        column.addView(Button(this).apply {
            setText(R.string.always_on_settings)
            setOnClickListener { startActivity(Intent(SystemSettings.ACTION_VPN_SETTINGS)) }
        })
        column.addView(Button(this).apply {
            setText(R.string.show_logs)
            setOnClickListener { showLogs() }
        })

        showProvider()
        showDns()
        return ScrollView(this).apply { addView(column) }
    }

    private fun showProvider() {
        riseupOptions.visibility = if (settings.provider == "riseup") View.VISIBLE else View.GONE
        warpOptions.visibility = if (settings.provider == "warp") View.VISIBLE else View.GONE
        protonOptions.visibility = if (settings.provider == "proton") View.VISIBLE else View.GONE
    }

    /** "Quad9 · DoH3": the resolver and protocol in use, as the desktop shows them. */
    private fun dnsSummary(reply: JSONObject): String {
        val mode = reply.optString("dns")
        if (mode == "default") return getString(R.string.dns_provider)
        val resolver = reply.optString("dns_resolver").ifEmpty { mode.substringBefore('-') }
        val name = when (resolver.substringBefore('_')) {
            "quad9" -> getString(R.string.dns_quad9)
            "adguard" -> getString(R.string.dns_adguard)
            "controld" -> getString(R.string.dns_controld)
            "cloudflare" -> getString(R.string.dns_cloudflare)
            "auto" -> getString(R.string.dns_protocol_auto)
            else -> resolver
        }
        val protocol = when (reply.optString("dns_protocol")) {
            "h3" -> "DoH3"
            "h2" -> "DoH2"
            "doq" -> "DoQ"
            else -> ""
        }
        return listOf(name, protocol).filter { it.isNotEmpty() }.joinToString(" · ")
    }

    private fun showDns() {
        val provider = settings.dnsProvider
        dnsOptions.visibility = if (provider == "default") View.GONE else View.VISIBLE
        if (provider == "default") return
        // Cloudflare offers no DoQ: the library uses Automatic for it instead.
        dnsProtocols.findViewWithTag<RadioButton>("doq")?.isEnabled = provider != "cloudflare"
        // The filtering choices come from the library, so they match the desktop's.
        dnsFiltering.removeAllViews()
        val reply = JSONObject(Native.request("dns_configurations", provider, ""))
        val rows = reply.optJSONArray("configurations") ?: return
        val ids = (0 until rows.length()).map { rows.getJSONObject(it).optString("id") }
        val labels = (0 until rows.length()).map { rows.getJSONObject(it).optString("label") }
        if (ids.isEmpty()) return
        val current = ids.indexOf(settings.dnsConfiguration(provider)).coerceAtLeast(0)
        dnsFiltering.addView(spinner(labels, current) { index ->
            if (ids[index] != settings.dnsConfiguration(provider)) {
                settings.setDnsConfiguration(provider, ids[index]); changed()
            }
        })
    }

    // Actions ----------------------------------------------------------------

    /** A connection setting changed: reconnect if a tunnel is up. */
    private fun changed() {
        if (settings.wanted && state in ACTIVE_STATES) {
            MustelaVpnService.start(this, MustelaVpnService.ACTION_CONNECT)
        }
    }

    private fun onPower() {
        if (settings.wanted || state in ACTIVE_STATES) {
            MustelaVpnService.start(this, MustelaVpnService.ACTION_DISCONNECT)
            settings.wanted = false
            refresh()
            return
        }
        if (settings.provider == "warp" && !settings.warpTermsAccepted) {
            AlertDialog.Builder(this)
                .setTitle(R.string.warp_terms_title)
                .setMessage(R.string.warp_terms)
                .setPositiveButton(R.string.accept) { _, _ -> settings.warpTermsAccepted = true; onPower() }
                .setNegativeButton(android.R.string.cancel, null)
                .show()
            return
        }
        if (settings.provider == "warp" && !settings.warpMasque && !profileSaved("warp")) {
            setBusy(R.string.warp_enrolling)
            background.execute {
                val reply = JSONObject(Native.request("warp_enroll", "", ""))
                main.post {
                    busy = false
                    if (reply.optBoolean("ok")) onPower() else showError(reply.optString("message"))
                    refresh()
                }
            }
            return
        }
        if (settings.provider == "proton" && !profileSaved("proton")) {
            showError(getString(R.string.proton_missing))
            return
        }
        requestVpn { MustelaVpnService.start(this, MustelaVpnService.ACTION_CONNECT) }
    }

    private var afterPermission: (() -> Unit)? = null

    /** Asks for the VPN permission when Android needs it, then runs [then]. */
    private fun requestVpn(then: () -> Unit) {
        val intent = VpnService.prepare(this)
        if (intent == null) { then(); return }
        afterPermission = then
        startActivityForResult(intent, REQUEST_VPN)
    }

    @Deprecated("Activity result API without AndroidX")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQUEST_VPN -> {
                val then = afterPermission
                afterPermission = null
                if (resultCode == RESULT_OK) then?.invoke() else showError(getString(R.string.vpn_permission_denied))
            }
            REQUEST_PROFILE -> data?.data?.takeIf { resultCode == RESULT_OK }?.let(::importProfile)
        }
    }

    private fun importProfile(uri: Uri) {
        setBusy(R.string.proton_importing)
        background.execute {
            val text = try {
                contentResolver.openInputStream(uri)?.use { input ->
                    val buffer = ByteArray(MAX_PROFILE + 1)
                    var size = 0
                    while (size < buffer.size) {
                        val read = input.read(buffer, size, buffer.size - size)
                        if (read < 0) break
                        size += read
                    }
                    if (size > MAX_PROFILE) null else String(buffer, 0, size, Charsets.UTF_8)
                }
            } catch (_: Exception) { null }
            val reply = if (text == null) null else JSONObject(Native.request("wireguard_import", "proton", text))
            main.post {
                busy = false
                when {
                    reply == null -> showError(getString(R.string.proton_unreadable))
                    reply.optBoolean("ok") -> changed()
                    else -> showError(reply.optString("message"))
                }
                refresh()
            }
        }
    }

    private fun loadRegions() {
        val protocol = settings.riseupProtocol
        background.execute {
            val reply = JSONObject(Native.request("riseup_regions", protocol, ""))
            val list = reply.optJSONArray("regions") ?: return@execute
            val ids = mutableListOf("auto")
            val names = mutableListOf(getString(R.string.region_auto))
            for (index in 0 until list.length()) {
                val entry = list.getJSONObject(index)
                ids += entry.getString("id")
                names += entry.getString("name")
            }
            main.post {
                if (isDestroyed) return@post
                regionIds = ids
                val selected = ids.indexOf(settings.riseupRegion).coerceAtLeast(0)
                regions.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_dropdown_item, names)
                regions.setSelection(selected, false)
                regions.onItemSelectedListener = object : AdapterView.OnItemSelectedListener {
                    override fun onItemSelected(parent: AdapterView<*>?, view: View?, position: Int, id: Long) {
                        val region = regionIds.getOrElse(position) { "auto" }
                        if (region != settings.riseupRegion) { settings.riseupRegion = region; changed() }
                    }
                    override fun onNothingSelected(parent: AdapterView<*>?) {}
                }
            }
        }
    }

    private fun profileSaved(provider: String): Boolean =
        JSONObject(Native.status()).optJSONObject("profiles")?.optBoolean(provider) == true

    private fun setBusy(text: Int) {
        busy = true
        status.setText(text)
        power.isEnabled = false
    }

    private fun showError(message: String) {
        AlertDialog.Builder(this).setMessage(message).setPositiveButton(android.R.string.ok, null).show()
    }

    private fun showLogs() {
        val text = Native.logs().ifEmpty { getString(R.string.no_logs) }
        val view = TextView(this).apply {
            setText(text)
            setTextIsSelectable(true)
            typeface = Typeface.MONOSPACE
            textSize = 11f
            setPadding(dp(16), dp(8), dp(16), dp(8))
            movementMethod = ScrollingMovementMethod()
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.show_logs)
            .setView(ScrollView(this).apply { addView(view) })
            .setPositiveButton(android.R.string.ok, null)
            .setNeutralButton(R.string.copy) { _, _ ->
                getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Mustela VPN log", text))
            }
            .show()
    }

    // Status -----------------------------------------------------------------

    private fun refresh() {
        if (busy) return
        val reply = JSONObject(Native.status())
        state = reply.optString("state", "disconnected")
        val provider = reply.optString("provider")
        val name = getString(when (provider) {
            "warp" -> R.string.provider_warp
            "proton" -> R.string.provider_proton
            else -> R.string.provider_riseup
        })
        protonState.setText(if (reply.optJSONObject("profiles")?.optBoolean("proton") == true)
            R.string.proton_saved else R.string.proton_missing)
        val blocking = reply.optBoolean("kill_switch") && settings.killSwitch
        when (state) {
            "connected" -> {
                status.text = getString(R.string.status_connected, name)
                val place = listOf(reply.optString("city"), reply.optString("country"), reply.optString("colo"))
                    .filter { it.isNotEmpty() }.joinToString(" · ")
                val seconds = reply.optLong("connected_seconds")
                val dns = dnsSummary(reply)
                detail.text = listOf(place, getString(R.string.status_dns, dns),
                    String.format("%d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60))
                    .filter { it.isNotEmpty() }.joinToString("\n")
                power.setText(R.string.disconnect)
            }
            "reconnecting" -> {
                // OpenVPN lost its server or network and is getting it back;
                // the kill switch, if on, blocks traffic meanwhile.
                status.setText(R.string.status_reconnecting)
                detail.text = name
                power.setText(R.string.disconnect)
            }
            "connecting" -> {
                status.text = getString(R.string.status_connecting, name)
                detail.text = ""
                power.setText(R.string.cancel)
            }
            else -> {
                status.setText(if (settings.wanted) R.string.status_reconnecting
                    else if (blocking) R.string.status_blocked else R.string.status_disconnected)
                detail.text = reply.optString("message")
                power.setText(if (settings.wanted) R.string.cancel else R.string.connect)
            }
        }
        power.isEnabled = true
    }
}
