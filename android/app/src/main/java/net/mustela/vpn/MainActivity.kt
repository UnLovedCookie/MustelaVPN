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
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.Executors
import kotlin.concurrent.thread

/**
 * The app's screen, laid out as the desktop app: a header with the
 * navigation pill, then Connection, VPN, DNS and Settings pages. Changing
 * a connection setting while connected reconnects with it, as the desktop
 * app does.
 */
class MainActivity : Activity() {
    companion object {
        /** Whether the user is looking at this app. */
        @Volatile var visible = false
            private set

        private const val REQUEST_VPN = 1
        private const val REQUEST_NOTIFICATIONS = 3
        /** States in which a tunnel is up or on its way up. */
        private val ACTIVE_STATES = setOf("connected", "connecting", "reconnecting")
        /** Provider logos, by the ids the library's table uses. */
        private val LOGOS = mapOf(
            "riseup" to R.drawable.logo_riseup, "warp" to R.drawable.logo_warp, "proton" to R.drawable.logo_proton,
            "windscribe" to R.drawable.logo_windscribe, "vpngate" to R.drawable.logo_vpngate,
            "quad9" to R.drawable.logo_quad9, "adguard" to R.drawable.logo_adguard, "controld" to R.drawable.logo_controld,
            "cloudflare" to R.drawable.logo_cloudflare,
        )
    }

    private lateinit var settings: Settings
    private lateinit var palette: Palette
    private val main = Handler(Looper.getMainLooper())
    private val background = Executors.newSingleThreadExecutor()
    private var state = "disconnected"
    /** A setup step the app runs itself (WARP registration, profile import). */
    private var busy: Int? = null
    private var tab = 0

    private lateinit var title: TextView
    private lateinit var tabs: PillTabs
    private lateinit var notice: LinearLayout
    private lateinit var noticeText: TextView
    private lateinit var pages: List<View>

    private lateinit var power: PowerButton
    private lateinit var stateText: TextView
    private lateinit var endpoint: TextView
    private lateinit var location: TextView
    private lateinit var duration: TextView

    private lateinit var providerCards: List<ProviderCard>
    private lateinit var regionRow: View
    private lateinit var regions: ComboBox
    private lateinit var protocolRow: View
    private lateinit var protocols: ComboBox
    private var protocolMenu = Menu(JSONArray())
    private lateinit var protocolNote: TextView
    private lateinit var providerNote: TextView

    private lateinit var dnsCards: List<ProviderCard>
    private lateinit var dnsOptions: LinearLayout
    private lateinit var dnsProtocols: ComboBox
    private val dnsProtocolMenu by lazy { Menu(catalog.getJSONArray("dns_protocols")) }
    private lateinit var dnsFilteringRow: View
    private lateinit var dnsFiltering: ComboBox
    private var dnsFilteringMenu = Menu(JSONArray())

    private lateinit var killSwitch: SwitchView
    private lateinit var torSwitch: SwitchView
    private var regionIds = listOf("auto")

    /** A menu from the library: the ids it saves and the labels it shows. */
    private class Menu(rows: JSONArray) {
        val ids = rows.objects().map { it.getString("id") }
        val labels = rows.objects().map { it.getString("label") }
        /** The entry for [id], or the first (Automatic) for one it does not have. */
        fun index(id: String) = ids.indexOf(id).coerceAtLeast(0)
    }

    private val poll = object : Runnable {
        override fun run() {
            refresh()
            main.postDelayed(this, 1000)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        settings = Settings(this)
        palette = Palette.of(this)
        Native.ready(this)
        tab = savedInstanceState?.getInt("tab") ?: 0
        // Draw edge to edge on every version, as Android 15 does anyway, and
        // pad for the system bars ourselves.
        @Suppress("DEPRECATION")
        window.setDecorFitsSystemWindows(false)
        setContentView(build())
        styleSystemBars()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        }
        loadRegions()
        AutoConnect.apply(this)
        Updater.schedule(this)
        // A new start of the app connects with Auto connect; a rotation does not.
        if (savedInstanceState == null && settings.autoConnect && !settings.wanted) AutoConnect.connect(this)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt("tab", tab)
    }

    override fun onResume() {
        super.onResume()
        visible = true
        resumeWanted()
        main.post(poll)
    }

    /**
     * The VPN was on when the phone restarted or the app was stopped, and
     * nothing brought it back (Android's always-on VPN would have): connect
     * again now, rather than show Reconnecting with no attempt running.
     * Without the VPN permission any more, it simply shows Disconnected.
     */
    private fun resumeWanted() {
        if (!settings.wanted || MustelaVpnService.running) return
        if (VpnService.prepare(this) == null) {
            MustelaVpnService.start(this, MustelaVpnService.ACTION_CONNECT)
        } else {
            settings.wanted = false
        }
    }

    override fun onPause() {
        visible = false
        main.removeCallbacks(poll)
        super.onPause()
    }

    override fun onDestroy() {
        background.shutdown()
        super.onDestroy()
    }

    @Deprecated("Back handling without AndroidX")
    override fun onBackPressed() {
        // Back returns to the Connection page before leaving the app.
        if (tab != 0) { tabs.select(0); showTab(0) } else @Suppress("DEPRECATION") super.onBackPressed()
    }

    // Layout -----------------------------------------------------------------

    private fun px(value: Float) = (value * resources.displayMetrics.density + 0.5f).toInt()

    private fun styleSystemBars() {
        window.decorView.setBackgroundColor(palette.window)
        // Android 15 draws apps edge to edge: dark icons on the light palette.
        val light = if (palette.dark) 0 else
            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(light,
            WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS)
        @Suppress("DEPRECATION")
        if (Build.VERSION.SDK_INT < 35) { window.statusBarColor = palette.window; window.navigationBarColor = palette.window }
    }

    private fun build(): View {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.window)
            // The desktop's margins, plus the system bars once Android reports them.
            setPadding(px(18f), px(14f), px(18f), 0)
            setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(bars.left + px(18f), bars.top + px(14f), bars.right + px(18f), bars.bottom)
                insets
            }
        }
        val header = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL; gravity = Gravity.CENTER_VERTICAL }
        header.addView(ImageView(this).apply { setImageResource(R.drawable.logo_mustela); importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO },
            LinearLayout.LayoutParams(px(30f), px(30f)))
        title = TextView(this).apply { textSize = 25f; typeface = Brand.BOLD; setTextColor(palette.text) }
        header.addView(title, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = px(10f) })
        root.addView(header)
        val labels = listOf(R.string.tab_connection, R.string.tab_vpn, R.string.tab_dns, R.string.tab_settings).map(::getString)
        tabs = PillTabs(this, palette, labels) { index -> showTab(index) }
        root.addView(tabs, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = px(14f) })
        root.addView(buildNotice(), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
            .apply { topMargin = px(10f) })

        val container = FrameLayout(this)
        pages = listOf(connectionPage(), scroll(vpnPage()), scroll(dnsPage()), scroll(settingsPage()))
        pages.forEach { container.addView(it, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT)) }
        root.addView(container, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
        tabs.select(tab, animate = false)
        showTab(tab, animate = false)
        showProvider()
        showDns()
        return root
    }

    private fun scroll(content: View) = ScrollView(this).apply {
        isVerticalScrollBarEnabled = false
        overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
        addView(content)
    }

    private fun showTab(index: Int, animate: Boolean = true) {
        val previous = tab
        tab = index
        title.setText(listOf(R.string.app_name, R.string.title_vpn, R.string.title_dns, R.string.title_settings)[index])
        pages.forEachIndexed { page, view ->
            if (page == index) {
                view.visibility = View.VISIBLE
                if (animate && page != previous) {
                    // The desktop slides pages in; a short slide in the tab's direction.
                    view.alpha = 0f
                    view.translationX = px(if (index > previous) 24f else -24f).toFloat()
                    view.animate().alpha(1f).translationX(0f).setDuration(160).start()
                }
            } else view.visibility = View.GONE
        }
    }

    private fun buildNotice(): View {
        notice = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(px(14f), px(10f), px(10f), px(10f))
            background = rounded(palette.alternate, Brand.NOTICE_BORDER, px(12f).toFloat(), px(1f))
            visibility = View.GONE
            // Tap to dismiss; the next failure shows again.
            isClickable = true
            setOnClickListener { hideNotice() }
        }
        noticeText = Text.muted(this, palette, "").apply { maxLines = 4 }
        notice.addView(noticeText, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        notice.addView(PillButton(this, palette, getString(R.string.show_logs)).apply { setOnClickListener { showLogs() } },
            LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { marginStart = px(8f) })
        return notice
    }

    private fun connectionPage(): View {
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            setPadding(0, 0, 0, px(48f))
        }
        power = PowerButton(this, palette).apply { setOnClickListener { onPower() } }
        column.addView(power)
        stateText = TextView(this).apply {
            textSize = 28f; typeface = Brand.SEMIBOLD; setTextColor(palette.text); gravity = Gravity.CENTER
            setPadding(0, px(24f), 0, px(4f))
        }
        column.addView(stateText)
        fun line(color: Int = palette.muted) = Text.muted(this, palette, "", 14f).apply {
            gravity = Gravity.CENTER; setTextColor(color); setPadding(0, px(3f), 0, px(3f))
        }
        endpoint = line()
        location = line()
        duration = line()
        listOf(endpoint, location, duration).forEach(column::addView)
        return column
    }

    private fun section(text: Int) = Text.muted(this, palette, getString(text), 13f).apply {
        typeface = Brand.MEDIUM
        setPadding(px(4f), px(18f), 0, px(6f))
    }

    private fun note(text: Int) = note(getString(text))
    private fun note(text: String) = Text.muted(this, palette, text, 13f).apply { setPadding(px(4f), px(4f), px(4f), px(8f)) }

    /** A label on the left and a control on the right, as the desktop's rows. */
    private fun row(label: Int, control: View, controlWidth: Int = px(176f)): View =
        LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = px(56f)
            setPadding(px(4f), 0, 0, 0)
            addView(Text.label(this@MainActivity, palette, getString(label)),
                LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginEnd = px(12f) })
            addView(control, LinearLayout.LayoutParams(controlWidth, ViewGroup.LayoutParams.WRAP_CONTENT))
        }

    private fun switchRow(label: Int, view: SwitchView, toggled: (Boolean) -> Unit): View {
        val row = row(label, view, ViewGroup.LayoutParams.WRAP_CONTENT)
        row.isClickable = true
        row.isFocusable = true
        row.setOnClickListener {
            view.setChecked(!view.checked, true)
            row.contentDescription = "${getString(label)}, ${getString(if (view.checked) R.string.on else R.string.off)}"
            toggled(view.checked)
        }
        row.contentDescription = "${getString(label)}, ${getString(if (view.checked) R.string.on else R.string.off)}"
        return row
    }

    private fun cards(column: LinearLayout, list: List<ProviderCard>) {
        list.forEach { card ->
            column.addView(card, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
                .apply { topMargin = px(8f) })
        }
    }

    private fun openPolicy(url: String) {
        if (url.isNotEmpty()) {
            try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: Exception) { showError(url) }
        }
    }

    /** The provider and DNS cards, with the names, tags and privacy links the library holds for both apps. */
    private val catalog: JSONObject by lazy { JSONObject(Native.request("providers", "", "")) }

    private fun cardsFrom(list: JSONArray): List<ProviderCard> = list.objects().map { entry ->
        val tags = entry.getJSONArray("tags")
        ProviderCard(this, palette, entry.getString("id"), entry.getString("title"),
            (0 until tags.length()).joinToString(" · ") { tags.getString(it) }, LOGOS[entry.getString("id")],
            entry.getString("policy").isNotEmpty()) { openPolicy(entry.getString("policy")) }
    }

    private fun vpnPage(): View {
        val column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(0, px(6f), 0, px(24f)) }
        providerCards = cardsFrom(catalog.getJSONArray("vpn"))
        providerCards.forEach { card ->
            card.setOnClickListener {
                if (settings.provider == card.id) return@setOnClickListener
                settings.provider = card.id; hideNotice(); showProvider(); changed()
            }
        }
        cards(column, providerCards)
        column.addView(View(this), LinearLayout.LayoutParams(1, px(10f)))
        regions = ComboBox(this, palette) { index ->
            val region = regionIds.getOrElse(index) { "auto" }
            if (region != settings.region()) { settings.setRegion(region); changed() }
        }.apply { set(listOf(getString(R.string.region_auto)), 0) }
        regionRow = row(R.string.vpn_region, regions)
        column.addView(regionRow)
        protocols = ComboBox(this, palette) { index ->
            settings.setProtocol(protocolMenu.ids[index])
            // Some region lists depend on the protocol.
            loadRegions()
            changed()
        }
        protocolRow = row(R.string.vpn_protocol, protocols)
        column.addView(protocolRow)
        protocolNote = note("")
        column.addView(protocolNote)
        providerNote = note("")
        column.addView(providerNote)
        return column
    }

    private fun dnsPage(): View {
        val column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(0, px(6f), 0, px(24f)) }
        dnsCards = cardsFrom(catalog.getJSONArray("dns"))
        dnsCards.forEach { card ->
            card.setOnClickListener {
                if (settings.dnsProvider != card.id) { settings.dnsProvider = card.id; showDns(); changed() }
            }
        }
        cards(column, dnsCards)
        dnsOptions = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(0, px(10f), 0, 0) }
        dnsProtocols = ComboBox(this, palette) { index ->
            val value = dnsProtocolMenu.ids[index]
            if (value != settings.dnsProtocol) { settings.dnsProtocol = value; changed() }
        }
        dnsOptions.addView(row(R.string.dns_protocol, dnsProtocols))
        dnsFiltering = ComboBox(this, palette) { index ->
            val id = dnsFilteringMenu.ids[index]
            // Another filtering choice may offer other protocols.
            if (id != settings.dnsConfiguration) { settings.dnsConfiguration = id; showDns(); changed() }
        }
        dnsFilteringRow = row(R.string.dns_filtering, dnsFiltering)
        dnsOptions.addView(dnsFilteringRow)
        dnsOptions.addView(note(R.string.dns_note))
        column.addView(dnsOptions)
        return column
    }

    private fun settingsPage(): View {
        val column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(0, px(6f), 0, px(24f)) }
        killSwitch = SwitchView(this, palette).apply { setChecked(settings.killSwitch, false) }
        column.addView(switchRow(R.string.kill_switch, killSwitch) { value ->
            settings.killSwitch = value
            if (state == "disconnected" && !settings.wanted) {
                // Applies at once: blocks now, or stops blocking.
                if (value) requestVpn { MustelaVpnService.start(this, MustelaVpnService.ACTION_SETTINGS) }
                else MustelaVpnService.start(this, MustelaVpnService.ACTION_SETTINGS)
            } else changed()
        })
        column.addView(note(R.string.kill_switch_note))
        torSwitch = SwitchView(this, palette).apply { setChecked(settings.torSetup, false) }
        column.addView(switchRow(R.string.tor_setup, torSwitch) { value ->
            settings.torSetup = value
            // Takes effect for the next setup request; no reconnect needed.
            // While a tunnel is up the library keeps its kill switch state and takes only the Tor choice.
            Native.request("settings", if (settings.killSwitch) "on" else "off", if (value) "on" else "off")
        })
        column.addView(note(R.string.tor_setup_note))
        column.addView(switchRow(R.string.auto_connect, SwitchView(this, palette).apply { setChecked(settings.autoConnect, false) }) { value ->
            settings.autoConnect = value
            AutoConnect.apply(this)
            if (value && !settings.wanted) requestVpn { AutoConnect.connect(this) }
        })
        column.addView(note(R.string.auto_connect_note))
        column.addView(switchRow(R.string.start_at_login, SwitchView(this, palette).apply { setChecked(settings.startAtLogin, false) }) { value ->
            settings.startAtLogin = value
        })
        column.addView(note(R.string.start_at_login_note))
        column.addView(row(R.string.always_on, PillButton(this, palette, getString(R.string.open)).apply {
            setOnClickListener { startActivity(Intent(SystemSettings.ACTION_VPN_SETTINGS)) }
        }, ViewGroup.LayoutParams.WRAP_CONTENT))
        column.addView(note(R.string.always_on_note))
        column.addView(switchRow(R.string.auto_update, SwitchView(this, palette).apply { setChecked(settings.autoUpdate, false) }) { value ->
            settings.autoUpdate = value
            Updater.schedule(this)
        })
        column.addView(note(R.string.auto_update_note))
        column.addView(row(R.string.updates, PillButton(this, palette, getString(R.string.check_updates)).apply {
            setOnClickListener { askToUpdate(this) }
        }, ViewGroup.LayoutParams.WRAP_CONTENT))
        column.addView(row(R.string.diagnostic_log, PillButton(this, palette, getString(R.string.show_logs)).apply {
            setOnClickListener { showLogs() }
        }, ViewGroup.LayoutParams.WRAP_CONTENT))
        val version = try { packageManager.getPackageInfo(packageName, 0).versionName } catch (_: Exception) { null }
        column.addView(Text.muted(this, palette, getString(R.string.version, version ?: "")).apply {
            setPadding(px(4f), px(18f), 0, 0)
        })
        return column
    }

    private fun showProvider() {
        val provider = settings.provider
        providerCards.forEach { it.chosen = it.id == provider }
        val card = catalog.getJSONArray("vpn").objects().first { it.getString("id") == provider }
        protocolMenu = Menu(card.getJSONArray("protocols"))
        protocols.set(protocolMenu.labels, protocolMenu.index(settings.protocol()))
        protocolRow.visibility = shownIf(protocolMenu.ids.isNotEmpty())
        regionRow.visibility = shownIf(card.getString("region_note").isNotEmpty())
        show(protocolNote, card.getString("protocol_note"))
        show(providerNote, card.getString("note"))
        loadRegions()
    }

    private fun shownIf(condition: Boolean) = if (condition) View.VISIBLE else View.GONE
    private fun show(view: TextView, text: String) { view.text = text; view.visibility = shownIf(text.isNotEmpty()) }

    private fun showDns() {
        val provider = settings.dnsProvider
        dnsCards.forEach { it.chosen = it.id == provider }
        dnsOptions.visibility = shownIf(provider != "default")
        if (provider == "default") return
        val offers = JSONObject(Native.request("dns_configurations", provider, settings.dnsConfiguration))
        val unavailable = offers.getJSONArray("unavailable")
        dnsProtocols.set(dnsProtocolMenu.labels, dnsProtocolMenu.index(settings.dnsMode.substringAfterLast('-')),
            (0 until unavailable.length()).map { dnsProtocolMenu.ids.indexOf(unavailable.getString(it)) }.toSet())
        dnsFilteringMenu = Menu(offers.getJSONArray("configurations"))
        dnsFilteringRow.visibility = shownIf(dnsFilteringMenu.ids.isNotEmpty())
        dnsFiltering.set(dnsFilteringMenu.labels, dnsFilteringMenu.index(settings.dnsConfiguration))
    }

    // Actions ----------------------------------------------------------------

    /** A connection setting changed: reconnect if a tunnel is up. */
    private fun changed() {
        if (settings.wanted && state in ACTIVE_STATES) {
            prepare { MustelaVpnService.start(this, MustelaVpnService.ACTION_CONNECT) }
        }
    }

    private fun onPower() {
        if (busy != null) return
        if (settings.wanted || state in ACTIVE_STATES) {
            MustelaVpnService.start(this, MustelaVpnService.ACTION_DISCONNECT)
            settings.wanted = false
            refresh()
            return
        }
        prepare {
            hideNotice()
            requestVpn { MustelaVpnService.start(this, MustelaVpnService.ACTION_CONNECT) }
        }
    }

    /**
     * What a connect with the chosen provider needs from the user first, for
     * the power button and for a reconnect after a change alike: Windscribe's
     * hashed account, its captcha and a profile for the chosen region.
     * Runs [then] once that is in place.
     */
    private fun prepare(then: () -> Unit) {
        if (busy != null) return
        if (settings.provider == "windscribe") windscribeEnroll("", then) else then()
    }

    private var afterPermission: (() -> Unit)? = null

    /** Asks for the VPN permission when Android needs it, then runs [then]. */
    private fun requestVpn(then: () -> Unit) {
        val intent = VpnService.prepare(this)
        if (intent == null) { then(); return }
        afterPermission = then
        @Suppress("DEPRECATION")
        startActivityForResult(intent, REQUEST_VPN)
    }

    @Deprecated("Activity result API without AndroidX")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        when (requestCode) {
            REQUEST_VPN -> {
                val then = afterPermission
                afterPermission = null
                if (resultCode == RESULT_OK) then?.invoke() else showNotice(getString(R.string.vpn_permission_denied))
            }
        }
    }

    /** Fills the region list from the library, as the desktop does for each provider. */
    private fun loadRegions() {
        val provider = settings.provider
        val protocol = settings.protocol()
        if (regionRow.visibility != View.VISIBLE) return
        background.execute {
            val reply = JSONObject(Native.request("${provider}_regions", protocol, ""))
            val list = reply.optJSONArray("regions") ?: return@execute
            val ids = mutableListOf("auto")
            val names = mutableListOf(getString(R.string.region_auto))
            list.objects().forEach { ids += it.getString("id"); names += it.getString("name") }
            main.post {
                if (isDestroyed || settings.provider != provider || settings.protocol() != protocol) return@post
                regionIds = ids
                regions.set(names, ids.indexOf(settings.region(provider)).coerceAtLeast(0))
            }
        }
    }

    /**
     * Windscribe: makes the anonymous account when there is none, asks for
     * its captcha, and gets a WireGuard profile for the chosen region. The
     * library does the work (core/src/windscribe.rs); this shows what it asks.
     */
    private fun windscribeEnroll(mode: String, then: () -> Unit) {
        if (busy != null) return
        setBusy(R.string.windscribe_setting_up)
        background.execute {
            val account = JSONObject(Native.request("windscribe_account", "", ""))
            val reply = if (account.optBoolean("ok") && !account.optBoolean("account"))
                JSONObject(Native.request("windscribe_signup", "", ""))
            else JSONObject(Native.request("windscribe_enroll", settings.region(), mode))
            main.post { busy = null; windscribeAnswer(reply, then); refresh() }
        }
    }

    private fun windscribeAnswer(reply: JSONObject, then: () -> Unit) {
        if (!reply.optBoolean("ok")) { showNotice(reply.optString("message")); return }
        val captcha = reply.optString("captcha")
        if (captcha.isNotEmpty()) {
            askCaptcha(captcha, reply.optBoolean("signup")) { solution ->
                setBusy(R.string.windscribe_setting_up)
                background.execute {
                    val next = JSONObject(Native.request("windscribe_captcha", solution, ""))
                    main.post { busy = null; windscribeAnswer(next, then); refresh() }
                }
            }
            return
        }
        // Signed in: ask for the profile now (a new account resumes, an old one re-authenticated).
        if (reply.has("done")) {
            windscribeEnroll(if (reply.optBoolean("rotated")) "resume" else "reauth", then)
            return
        }
        loadRegions()
        then()
    }

    private fun askCaptcha(art: String, signup: Boolean, solved: (String) -> Unit) {
        val input = android.widget.EditText(this).apply { setSingleLine(); setHint(R.string.windscribe_captcha_title) }
        val picture = TextView(this).apply {
            text = art; typeface = Typeface.MONOSPACE; textSize = 14f; setTextIsSelectable(false)
        }
        val box = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(px(16f), px(8f), px(16f), px(8f))
            addView(android.widget.HorizontalScrollView(context).apply { addView(picture) })
            addView(input)
        }
        AlertDialog.Builder(this)
            .setTitle(R.string.windscribe_captcha_title)
            .setMessage(if (signup) R.string.windscribe_captcha_signup else R.string.windscribe_captcha_signin)
            .setView(box)
            .setPositiveButton(R.string.continue_button) { _, _ ->
                val text = input.text.toString().trim()
                if (text.isNotEmpty()) solved(text)
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    /** While Android replaces the app, nothing of it is left to hold traffic back. */
    private fun askToUpdate(button: PillButton) {
        if (!MustelaVpnService.guarding) return update(button)
        AlertDialog.Builder(this).setMessage(R.string.update_unguarded)
            .setPositiveButton(R.string.continue_button) { _, _ -> update(button) }
            .setNegativeButton(android.R.string.cancel, null).show()
    }

    /** Checks for an update and installs it at once. The new version connects again if this one was connected. */
    private fun update(button: PillButton) {
        fun show(text: Int, enabled: Boolean = false) { button.setText(text); button.isEnabled = enabled }
        show(R.string.checking)
        thread(name = "mustela-update") {
            val message = try {
                when (val release = Updater.newest()) {
                    null -> getString(R.string.up_to_date)
                    else -> {
                        main.post { show(R.string.downloading) }
                        Updater.install(applicationContext, release, Updater.download(release), ask = false)
                        null
                    }
                }
            } catch (error: Exception) { getString(R.string.update_failed, error.message) }
            main.post {
                show(R.string.check_updates, enabled = true)
                if (message != null && !isDestroyed) showError(message)
            }
        }
    }

    private fun setBusy(text: Int) {
        hideNotice()
        busy = text
        stateText.setText(text)
        power.phase = Phase.CONNECTING
    }

    private fun showNotice(message: String) {
        noticeText.text = message
        notice.visibility = View.VISIBLE
    }

    private fun hideNotice() { notice.visibility = View.GONE }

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
            setPadding(px(16f), px(8f), px(16f), px(8f))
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

    private var lastError = ""

    private fun refresh() {
        if (busy != null) return
        val reply = JSONObject(Native.status())
        state = reply.optString("state", "disconnected")
        val blocking = reply.optBoolean("kill_switch") && settings.killSwitch
        var place = ""
        var time = ""
        when (state) {
            "connected" -> {
                stateText.setText(R.string.state_connected)
                power.phase = Phase.ONLINE
                endpoint.text = reply.optString("route")
                place = locationText(reply)
                val seconds = reply.optLong("connected_seconds")
                time = getString(R.string.connected_for,
                    String.format(Locale.ROOT, "%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60))
                power.contentDescription = getString(R.string.disconnect_vpn)
            }
            "reconnecting" -> {
                // The network or server went away and the tunnel is coming
                // back; the kill switch, if on, blocks traffic meanwhile.
                stateText.setText(R.string.state_reconnecting)
                power.phase = Phase.CONNECTING
                endpoint.text = reply.optString("route")
                power.contentDescription = getString(R.string.disconnect_vpn)
            }
            "connecting" -> {
                stateText.setText(R.string.state_connecting)
                power.phase = Phase.CONNECTING
                endpoint.text = chosenRoute()
                power.contentDescription = getString(R.string.cancel_connection)
            }
            else -> {
                stateText.setText(if (settings.wanted) R.string.state_reconnecting
                    else if (blocking) R.string.state_blocked else R.string.state_disconnected)
                power.phase = if (settings.wanted) Phase.CONNECTING else Phase.IDLE
                endpoint.text = chosenRoute()
                power.contentDescription = getString(if (settings.wanted) R.string.cancel_connection else R.string.connect_vpn)
                // The last failure, until the next connect clears it.
                val message = reply.optString("message")
                if (message.isNotEmpty() && message != lastError) showNotice(message)
                lastError = message
            }
        }
        if (state in ACTIVE_STATES) { hideNotice(); lastError = "" }
        location.text = place
        location.visibility = if (place.isEmpty()) View.GONE else View.VISIBLE
        duration.text = time
        duration.visibility = if (time.isEmpty()) View.GONE else View.VISIBLE
        stateText.contentDescription = stateText.text
    }

    /** What a connect would use, worded by the library as the desktop's summary line is. */
    private fun chosenRoute(): String =
        JSONObject(Native.request("route_summary", settings.provider, settings.options())).optString("route")

    /** "Location: Paris", or the country and Cloudflare data center for WARP. */
    private fun locationText(reply: JSONObject): String {
        val city = reply.optString("city")
        if (city.isNotEmpty()) return getString(R.string.location, city)
        val code = reply.optString("country")
        val country = try { Locale.Builder().setRegion(code).build().getDisplayCountry(Locale.getDefault()) } catch (_: Exception) { "" }
        val colo = reply.optString("colo")
        val parts = listOfNotNull(country.ifEmpty { null }, colo.ifEmpty { null }?.let { "Cloudflare $it" })
        return if (parts.isEmpty()) "" else getString(R.string.location, parts.joinToString(" · "))
    }
}
