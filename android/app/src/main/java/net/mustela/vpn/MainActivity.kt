package net.mustela.vpn

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.PointF
import android.graphics.Rect
import android.graphics.Typeface
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings as SystemSettings
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale
import java.util.concurrent.Executors
import kotlin.concurrent.thread

/**
 * The app's screen, laid out as the desktop app: Home, VPN, DNS and Settings
 * side by side over the tabs, and the Region screen to their right. Changing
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
    private lateinit var theme: Theme
    private lateinit var flags: Flags
    private val main = Handler(Looper.getMainLooper())
    /** Loads region lists, which can take minutes over Tor, so Windscribe's account work has its own thread. */
    private val background = Executors.newSingleThreadExecutor()
    private val accounts = Executors.newSingleThreadExecutor()
    private var state = "disconnected"
    /** The app is setting up a provider itself (a Windscribe account or profile). */
    private var busy = false
    /** The user pressed Connect, so a captcha that Automatic's Windscribe account waits for may be shown. */
    private var captchaDue = false
    private var tab = 0
        set(value) { field = value; watchBack() }

    private lateinit var root: FrameLayout
    private lateinit var burrow: Burrow
    private lateinit var app: View
    private lateinit var tabs: TabBar
    private lateinit var pager: Pager
    private lateinit var regionScreen: RegionScreen
    /** How far the Region screen has pushed the app out to the left: 1 when it fills the screen. */
    private val slide = Tween(0f, 500, ::placeScreens)
    private var choosingRegion = false
        set(value) { field = value; watchBack() }
    /** Back from Android 13 on; [onBackPressed] is for older versions. */
    private val back by lazy { OnBackInvokedCallback { goBack() } }
    private val green = Tween(0f, Theme.STATE) { theme.connected = it; root.repaint() }

    private lateinit var ferret: Ferret
    private lateinit var stateText: TextView
    private lateinit var lineText: TextView
    private lateinit var clock: TextView
    private lateinit var notice: View
    /** How far the notice has slid in from above the screen. */
    private val noticeShown = Tween(0f, 280, ::placeNotice)
    private lateinit var noticeText: TextView
    private lateinit var connect: Button

    /** The provider and DNS cards, with the names, notes and privacy links the library holds for both apps. */
    private val catalog: JSONObject by lazy { JSONObject(Native.request("providers", "", "")) }
    private val vpnCards by lazy { catalog.getJSONArray("vpn").objects() }
    private val dnsCards by lazy { catalog.getJSONArray("dns").objects() }
    private val dnsProtocols by lazy { Menu(catalog.getJSONArray("dns_protocols")) }
    private lateinit var vpnList: ChoiceList
    private lateinit var vpnOptions: LinearLayout
    private lateinit var dnsList: ChoiceList
    private lateinit var dnsOptions: LinearLayout
    /** The Region rows of Home and of the VPN page. */
    private lateinit var homeRegion: OptionRow
    private var vpnRegion: OptionRow? = null
    /** Tailscale's state under its switch; it opens the sign-in page or explains the state. */
    private lateinit var tailscaleRow: OptionRow
    /** Android's "Block connections without VPN", which only Android's settings can change. */
    private lateinit var killSwitchRow: OptionRow
    private var regions = listOf<Region>()
    /** The code of the country the VPN comes out in, while connected and when known. */
    private var country = ""
    /** The city, where the provider names one. */
    private var city = ""

    /** A menu from the library: the ids it saves and the labels it shows. */
    private class Menu(rows: JSONArray) {
        val ids = rows.objects().map { it.getString("id") }
        val labels = rows.objects().map { it.getString("label") }
        /** The entry for [id], or the first (Automatic) for one it does not have. */
        fun index(id: String) = ids.indexOf(id).coerceAtLeast(0)
    }

    /** A place a provider lists. [country] is empty where the id already is the country. */
    private class Region(val id: String, val name: String, country: String) {
        /** The code of the country whose flag it has. */
        val flag = country.ifEmpty { id }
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
        Native.ready(this)
        settings.sendToLibrary()
        val design = JSONObject(Native.request("design", "", ""))
        theme = Theme(this, design)
        flags = Flags(this, design.getString("flags"))
        tab = savedInstanceState?.getInt("tab") ?: 0
        // Draw edge to edge on every version, as Android 15 does anyway, and
        // pad for the system bars ourselves.
        @Suppress("DEPRECATION")
        window.setDecorFitsSystemWindows(false)
        setContentView(build(design.getJSONObject("map")))
        styleSystemBars()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQUEST_NOTIFICATIONS)
        }
        AutoConnect.apply(this)
        Updater.schedule(this)
        // A new start of the app connects with Auto connect; a rotation does not.
        if (savedInstanceState == null && settings.autoConnect && !settings.wanted) AutoConnect.connect(this)
        if (savedInstanceState == null && settings.oldKillSwitch) moveKillSwitch()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt("tab", tab)
    }

    override fun onResume() {
        super.onResume()
        visible = true
        resumeWanted()
        MustelaVpnService.onChange = ::refresh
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
        MustelaVpnService.onChange = null
        main.removeCallbacks(poll)
        super.onPause()
    }

    override fun onDestroy() {
        background.shutdown()
        accounts.shutdown()
        super.onDestroy()
    }

    @Deprecated("Back handling without AndroidX")
    override fun onBackPressed() {
        if (choosingRegion || tab != 0) goBack() else @Suppress("DEPRECATION") super.onBackPressed()
    }

    /** Back closes the Region screen, then returns to Home before leaving the app. */
    private fun goBack() = if (choosingRegion) showRegions(false) else pager.turn(0)

    /** Takes Back only while it stays in the app, so Android can animate leaving it. */
    private fun watchBack() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        if (choosingRegion || tab != 0) onBackInvokedDispatcher.registerOnBackInvokedCallback(OnBackInvokedDispatcher.PRIORITY_DEFAULT, back)
        else onBackInvokedDispatcher.unregisterOnBackInvokedCallback(back)
    }

    // Layout -----------------------------------------------------------------

    private fun px(value: Float) = (value * resources.displayMetrics.density + 0.5f).toInt()

    private fun styleSystemBars() {
        // Android 15 draws apps edge to edge: dark icons on the light theme.
        val light = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(if (theme.dark) 0 else light, light)
        @Suppress("DEPRECATION")
        if (Build.VERSION.SDK_INT < 35) { window.statusBarColor = 0; window.navigationBarColor = 0 }
    }

    private fun build(map: JSONObject): View {
        val titles = listOf(R.string.tab_home, R.string.tab_vpn, R.string.tab_dns, R.string.tab_settings).map(::getString)
        tabs = TabBar(this, theme, titles, chosen = { pager.turn(it) }, dragged = { pager.hold(it) }, dropped = { pager.release() })
        pager = Pager(this, moved = { tabs.position = it; placeScreens(slide.value) }, turned = { tab = it; tabs.select(it) })
        listOf(homePage(), vpnPage(), dnsPage(), settingsPage()).forEach { pager.addView(scroll(it)) }
        buildNotice()
        val app = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(pager, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
            addView(tabs, LinearLayout.LayoutParams(MATCH_PARENT, px(56f)).apply { setMargins(px(EDGE), px(GAP), px(EDGE), 0) })
        }
        regionScreen = RegionScreen(this, theme, flags, map, back = { showRegions(false) }, chosen = ::setRegion,
            moved = { placeScreens(slide.value) })
        burrow = Burrow(this, theme) { ferret.tint }
        this.app = app
        root = FrameLayout(this).apply {
            background = Fill(0f) { theme.ground }
            // The Region screen's lead-in lies outside it.
            clipChildren = false
            addView(burrow)
            addView(app)
            addView(regionScreen)
            addView(notice, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT))
            setOnApplyWindowInsetsListener { _, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                app.setPadding(bars.left, bars.top, bars.right, (bars.bottom + px(6f)).coerceAtLeast(px(EDGE)))
                regionScreen.setPadding(bars.left, 0, bars.right, 0)
                regionScreen.inset(bars.top, bars.bottom)
                val edge = px(NOTICE_EDGE)
                (notice.layoutParams as FrameLayout.LayoutParams).setMargins(bars.left + edge, bars.top + edge, bars.right + edge, 0)
                notice.requestLayout()
                insets
            }
            addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ -> placeScreens(slide.value) }
        }
        pager.turn(tab, animate = false)
        showProvider()
        showDns()
        return root
    }

    /**
     * The app at the left and the Region screen at its right, which pushes it out as [at] goes to 1. The burrows run on
     * behind both and every page, and drift along with the Region screen's map.
     */
    private fun placeScreens(at: Float) {
        if (!::root.isInitialized) return
        val step = root.width + px(RegionScreen.LEAD)
        val density = resources.displayMetrics.density
        app.translationX = -at * step
        app.visibility = if (at < 1f) View.VISIBLE else View.INVISIBLE
        regionScreen.translationX = (1 - at) * step
        regionScreen.visibility = if (at > 0f) View.VISIBLE else View.INVISIBLE
        val drift = regionScreen.drift.apply { x *= at * density; y *= at * density }
        // Where the ferret is laid out on the Home page, wherever that page has moved.
        val place = Rect(0, 0, ferret.width, ferret.height).also { root.offsetDescendantRectToMyCoords(ferret, it) }
        burrow.place(PointF(place.exactCenterX(), place.exactCenterY()), at * step + tabs.position * root.width, drift, if (choosingRegion) 1.1f else 1f)
    }

    private fun showRegions(show: Boolean) {
        choosingRegion = show
        if (show) { loadRegions(); regionScreen.reveal(regionIndex()) }
        slide.to(if (show) 1f else 0f)
    }

    private fun scroll(content: View) = ScrollView(this).apply {
        isVerticalScrollBarEnabled = false
        isFillViewport = true
        overScrollMode = View.OVER_SCROLL_IF_CONTENT_SCROLLS
        // The burrows follow the ferret.
        setOnScrollChangeListener { _, _, _, _, _ -> placeScreens(slide.value) }
        addView(content)
    }

    private fun page() = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(px(EDGE), px(EDGE), px(EDGE), 0) }

    /** Adds [view] under the others, [GAP] apart. */
    private fun LinearLayout.stack(view: View) = addView(view, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply {
        topMargin = if (childCount > 0) px(GAP) else 0
    })

    private fun homePage(): View {
        ferret = Ferret(this, theme).apply { setOnClickListener { onPower() }; importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO }
        stateText = label(this, "", 28f, theme.text, Theme.BOLD).apply { setPadding(0, px(18f), 0, px(2f)) }
        lineText = label(this, "", 15f, theme.muted)
        clock = label(this, "", 15f, theme.muted)
        val middle = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER
            addView(ferret)
            listOf(stateText, lineText, clock).forEach { it.gravity = Gravity.CENTER; addView(it) }
        }
        connect = Button(this, theme, "", main = true).apply { setOnClickListener { onPower() } }
        homeRegion = regionRow(48f).apply {
            addView(IconView(context, Icon.PIN, 20f) { theme.muted }, 0, LinearLayout.LayoutParams(px(20f), px(20f)).apply { marginEnd = px(10f) })
        }
        return page().apply {
            addView(middle, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
            stack(connect)
            stack(card(this@MainActivity, theme).apply { addView(homeRegion) })
        }
    }

    /** What went wrong. It floats over the top of every screen until it is closed. */
    private fun buildNotice() {
        noticeText = label(this, "", 14f, theme.text).apply { maxLines = 4; ellipsize = TextUtils.TruncateAt.END }
        notice = LinearLayout(this).apply {
            gravity = Gravity.CENTER_VERTICAL
            background = Fill(dp(OUTER)) { theme.menu }
            elevation = dp(8f)
            setPadding(px(EDGE), px(4f), px(4f), px(4f))
            visibility = View.INVISIBLE
            // Taps on it stay off what is underneath.
            isClickable = true
            addView(noticeText, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
            addView(link(R.string.show_logs) { showLogs() })
            addView(Row(this@MainActivity, theme, 48f).apply {
                contentDescription = getString(R.string.close)
                setOnClickListener { hideNotice() }
                addView(IconView(this@MainActivity, Icon.CLOSE, 20f) { theme.muted })
            })
        }
    }

    private fun regionRow(height: Float) =
        OptionRow(this, theme, getString(R.string.vpn_region), Icon.RIGHT, height).apply { setOnClickListener { showRegions(true) } }

    /** Accent-colored text to tap. */
    private fun link(text: Int, clicked: () -> Unit) = label(this, getString(text), 15f, theme.accentText, Theme.SEMIBOLD).apply {
        gravity = Gravity.CENTER_VERTICAL
        minHeight = px(48f)
        setPadding(px(INNER), 0, px(INNER), 0)
        background = Fill(dp(INNER)) { pressed -> if (pressed) theme.press else 0 }
        isFocusable = true
        setOnClickListener { clicked() }
    }

    /** Holding a row explains it. */
    private fun View.explain(title: String, text: String) {
        if (text.isNotEmpty()) setOnLongClickListener { prompt(context, theme, title, text, getString(android.R.string.ok)); true }
    }

    /** The providers of one page on a card. */
    private fun choices(cards: List<JSONObject>, chosen: (String) -> Unit) = ChoiceList(this, theme).apply {
        onCard(theme)
        for (entry in cards) addView(ChoiceRow(context, theme, 60f).apply {
            val id = entry.getString("id")
            val title = entry.getString("title")
            val logo = LOGOS[id]?.let { image -> ImageView(context).apply { setImageResource(image) } }
                ?: IconView(context, if (id == "auto") Icon.BOLT else Icon.SHIELD, 28f) { theme.text }
            addView(logo, LinearLayout.LayoutParams(px(28f), px(28f)).apply { marginEnd = px(14f) })
            names(theme, title, entry.getString("summary"))
            addView(check)
            setOnClickListener { chosen(id) }
            explain(title, entry.getString("note"))
        })
    }

    private fun vpnPage(): View {
        vpnList = choices(vpnCards) { id ->
            if (settings.provider != id) { settings.provider = id; hideNotice(); showProvider(); changed() }
        }
        vpnOptions = card(this, theme)
        return page().apply { stack(vpnList); stack(vpnOptions) }
    }

    private fun dnsPage(): View {
        dnsList = choices(dnsCards) { id ->
            if (settings.dnsProvider != id) { settings.dnsProvider = id; showDns(); changed() }
        }
        dnsOptions = card(this, theme)
        return page().apply { stack(dnsList); stack(dnsOptions) }
    }

    /** An option that opens a menu. */
    private fun LinearLayout.menuRow(name: Int, menu: Menu, id: String, note: String = "", unavailable: Set<Int> = emptySet(), chosen: (String) -> Unit) {
        if (menu.ids.isEmpty()) return
        val current = menu.index(id)
        addView(OptionRow(context, theme, getString(name), Icon.DOWN).apply {
            value = menu.labels[current]
            setOnClickListener { PopOut(this, theme, menu.labels, current, unavailable) { chosen(menu.ids[it]) } }
            explain(getString(name), note)
        })
    }

    private fun LinearLayout.policyRow(url: String) {
        if (url.isNotEmpty()) addView(link(R.string.privacy_policy) {
            try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: Exception) { showError(url) }
        })
    }

    private fun provider(id: String = settings.provider) = vpnCards.first { it.getString("id") == id }

    private fun showProvider() {
        val card = provider()
        vpnList.choose(vpnCards.indexOf(card))
        val hasRegions = card.getString("region_note").isNotEmpty()
        vpnOptions.removeAllViews()
        vpnRegion = if (hasRegions) regionRow(48f).apply { explain(getString(R.string.vpn_region), card.getString("region_note")) } else null
        vpnRegion?.let(vpnOptions::addView)
        vpnOptions.menuRow(R.string.vpn_protocol, Menu(card.getJSONArray("protocols")), settings.protocol(), card.getString("protocol_note")) {
            settings.setProtocol(it)
            // Some region lists depend on the protocol.
            showProvider()
            changed()
        }
        card.getJSONArray("switches").objects().forEach { vpnOptions.addView(switch(it)) }
        vpnOptions.policyRow(card.getString("policy"))
        vpnOptions.visibility = shownIf(vpnOptions.childCount > 0)
        homeRegion.isEnabled = hasRegions
        regions = emptyList()
        showRegion()
        loadRegions()
    }

    private fun shownIf(condition: Boolean) = if (condition) View.VISIBLE else View.GONE

    private fun showDns() {
        val provider = settings.dnsProvider
        val card = dnsCards.first { it.getString("id") == provider }
        dnsList.choose(dnsCards.indexOf(card))
        dnsOptions.removeAllViews()
        dnsOptions.visibility = shownIf(provider != "default")
        if (provider == "default") return
        val offers = JSONObject(Native.request("dns_configurations", provider, settings.dnsConfiguration))
        val unavailable = offers.getJSONArray("unavailable")
        dnsOptions.menuRow(R.string.dns_protocol, dnsProtocols, settings.dnsMode.substringAfterLast('-'), getString(R.string.dns_note),
            (0 until unavailable.length()).map { dnsProtocols.ids.indexOf(unavailable.getString(it)) }.toSet()) {
            settings.dnsProtocol = it; showDns(); changed()
        }
        // Another filtering choice may offer other protocols.
        dnsOptions.menuRow(R.string.dns_filtering, Menu(offers.getJSONArray("configurations")), settings.dnsConfiguration) {
            settings.dnsConfiguration = it; showDns(); changed()
        }
        dnsOptions.policyRow(card.getString("policy"))
    }

    /** The row of an on/off setting (core/src/switches.rs). */
    private fun switch(entry: JSONObject): View {
        val id = entry.getString("id")
        val title = entry.getString("title")
        return SwitchRow(this, theme, title, entry.getString("summary"), settings.on(id)) { on ->
            settings.turn(id, on)
            switched(id, on)
        }.apply { explain(title, entry.getString("note")) }
    }

    /** What turning a setting on or off does beyond saving it. */
    private fun switched(id: String, on: Boolean) {
        // The next setup request follows it; no reconnect needed.
        settings.sendToLibrary()
        when (id) {
            "autoConnect" -> {
                AutoConnect.apply(this)
                if (on && !settings.wanted) requestVpn { AutoConnect.connect(this) }
            }
            "autoUpdate" -> Updater.schedule(this)
        }
    }

    private fun settingsPage(): View {
        fun opener(name: Int, clicked: () -> Unit) = Row(this, theme, 56f).apply {
            names(theme, getString(name))
            addView(IconView(context, Icon.RIGHT, ARROW) { theme.muted })
            setOnClickListener { clicked() }
        }
        tailscaleRow = OptionRow(this, theme, getString(R.string.status), Icon.RIGHT)
        val switches = Settings.switches.map { card ->
            card(this, theme).apply {
                card.forEach {
                    addView(switch(it))
                    if (it.getString("id") == "tailscale") addView(tailscaleRow)
                }
            }
        }
        killSwitchRow = OptionRow(this, theme, getString(R.string.kill_switch), Icon.RIGHT, 56f).apply {
            setOnClickListener {
                prompt(context, theme, getString(R.string.kill_switch), getString(R.string.kill_switch_note), getString(R.string.open),
                    other = getString(android.R.string.cancel), accepted = ::openVpnSettings)
            }
        }
        switches.first().addView(killSwitchRow, 0)
        val version = try { packageManager.getPackageInfo(packageName, 0).versionName } catch (_: Exception) { null }
        val more = card(this, theme).apply {
            addView(opener(R.string.diagnostic_log) { showLogs() })
            addView(LinearLayout(context).apply {
                gravity = Gravity.CENTER_VERTICAL
                minimumHeight = px(56f)
                setPadding(px(INNER), 0, 0, 0)
                addView(label(context, getString(R.string.version, version ?: ""), 15f, theme.muted), LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f))
                lateinit var check: TextView
                check = link(R.string.check_updates) { update(check) }
                addView(check)
            })
        }
        return page().apply { (switches + more).forEach { stack(it) } }
    }

    // Actions ----------------------------------------------------------------

    /** Android lists only the VPN apps that have its permission. */
    private fun openVpnSettings() = requestVpn { startActivity(Intent(SystemSettings.ACTION_VPN_SETTINGS)) }

    /** Asks whoever had the app's old kill switch on to turn on Android's. The old one blocks until then. */
    private fun moveKillSwitch() {
        prompt(this, theme, getString(R.string.kill_switch), getString(R.string.kill_switch_moved), getString(R.string.open),
            other = getString(R.string.turn_off), otherwise = ::dropOldKillSwitch, accepted = ::openVpnSettings)
    }

    private fun dropOldKillSwitch() {
        settings.oldKillSwitch = false
        settings.sendToLibrary()
        if (state == "disconnected" && !settings.wanted) MustelaVpnService.start(this, MustelaVpnService.ACTION_SETTINGS)
    }

    /** A connection setting changed: reconnect if a tunnel is up. */
    private fun changed() {
        if (settings.wanted && state in ACTIVE_STATES) {
            prepare { MustelaVpnService.start(this, MustelaVpnService.ACTION_CONNECT) }
        }
    }

    private fun onPower() {
        if (busy) return
        if (settings.wanted || state in ACTIVE_STATES) {
            MustelaVpnService.start(this, MustelaVpnService.ACTION_DISCONNECT)
            settings.wanted = false
            refresh()
            return
        }
        prepare {
            hideNotice()
            captchaDue = true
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
        if (busy) return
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
        if (provider().getString("region_note").isEmpty()) return
        background.execute {
            val reply = JSONObject(Native.request("${provider}_regions", protocol, ""))
            val list = reply.optJSONArray("regions") ?: return@execute
            val listed = list.objects().map { Region(it.getString("id"), it.getString("name"), it.optString("country")) }
            main.post {
                if (isDestroyed || settings.provider != provider || settings.protocol() != protocol) return@post
                regions = listed
                showRegion()
            }
        }
    }

    /** The chosen entry of the region list, where 0 is Automatic. */
    private fun regionIndex() = regions.indexOfFirst { it.id == settings.region() } + 1

    /** Shows the chosen region on its rows and on the map, where Automatic is the place it connected to. */
    private fun showRegion() {
        val saved = settings.region()
        val region = regions.getOrNull(regionIndex() - 1)
        // Before the list has loaded, a saved country still has a name.
        // Automatic shows the flag of the country it connected in.
        val automatic = flags.named(country, getString(R.string.region_auto), countryName(country))
        val name = if (region != null) flags.named(region.flag, region.name)
            else if (regions.isEmpty() && saved.length == 2) flags.named(saved, countryName(saved)) else automatic
        homeRegion.value = if (homeRegion.isEnabled) name else automatic
        vpnRegion?.value = name
        val spot = when {
            region != null -> JSONObject(Native.request("map_spot", region.flag, region.name))
            country.isNotEmpty() && settings.region() == "auto" -> JSONObject(Native.request("map_spot", country, city))
            else -> null
        }?.takeIf { it.has("x") }
        regionScreen.show(listOf(getString(R.string.region_auto)) + regions.map { it.name }, listOf("") + regions.map { it.flag }, regionIndex(),
            spot?.let { PointF(it.getDouble("x").toFloat(), it.getDouble("y").toFloat()) })
    }

    private fun setRegion(index: Int) {
        if (index == regionIndex()) return
        settings.setRegion(if (index == 0) "auto" else regions[index - 1].id)
        showRegion()
        changed()
    }

    private fun countryName(code: String): String =
        try { Locale.Builder().setRegion(code).build().getDisplayCountry(Locale.getDefault()) } catch (_: Exception) { "" }

    /**
     * Windscribe: makes the anonymous account when there is none, asks for
     * its captcha, and gets a WireGuard profile for the chosen region. The
     * library does the work (core/src/windscribe.rs); this shows what it asks.
     */
    private fun windscribeEnroll(mode: String, then: () -> Unit) {
        if (busy) return
        setBusy()
        accounts.execute {
            val account = JSONObject(Native.request("windscribe_account", "", ""))
            val reply = if (account.optBoolean("ok") && !account.optBoolean("account"))
                JSONObject(Native.request("windscribe_signup", "", ""))
            else JSONObject(Native.request("windscribe_enroll", settings.region(), mode))
            main.post { busy = false; windscribeAnswer(reply, then); refresh() }
        }
    }

    private fun windscribeAnswer(reply: JSONObject, then: () -> Unit) {
        if (!reply.optBoolean("ok")) { showNotice(reply.optString("message")); return }
        val captcha = reply.optString("captcha")
        if (captcha.isNotEmpty()) {
            askCaptcha(captcha, reply.optBoolean("signup")) { solution ->
                setBusy()
                accounts.execute {
                    val next = JSONObject(Native.request("windscribe_captcha", solution, ""))
                    main.post { busy = false; windscribeAnswer(next, then); refresh() }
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

    /**
     * Under Automatic, Windscribe's account is made in the background. When that needs a captcha,
     * this shows it once the user has pressed Connect and is connected. The answer readies Windscribe for the next connect.
     */
    private fun showWaitingCaptcha() {
        if (!captchaDue || settings.provider != "auto") return
        captchaDue = false
        accounts.execute {
            val reply = JSONObject(Native.request("windscribe_signup", "", ""))
            main.post { if (!isDestroyed) answerWaitingCaptcha(reply) }
        }
    }

    private fun answerWaitingCaptcha(reply: JSONObject) {
        if (!reply.optBoolean("ok")) { showNotice(reply.optString("message")); return }
        val captcha = reply.optString("captcha")
        if (captcha.isEmpty()) { loadRegions(); return }
        askCaptcha(captcha, reply.optBoolean("signup")) { solution ->
            accounts.execute {
                val next = JSONObject(Native.request("windscribe_captcha", solution, ""))
                main.post { if (!isDestroyed) answerWaitingCaptcha(next) }
            }
        }
    }

    private fun askCaptcha(art: String, signup: Boolean, solved: (String) -> Unit) {
        val input = EditText(this).apply {
            setSingleLine()
            setTextColor(theme.text)
            contentDescription = getString(R.string.windscribe_captcha_title)
            background = Fill(dp(INNER)) { theme.ground }
            setPadding(px(INNER), px(12f), px(INNER), px(12f))
        }
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            addView(HorizontalScrollView(context).apply { addView(label(context, art, 14f, theme.text, Typeface.MONOSPACE)) })
            stack(input)
        }
        val text = if (signup) R.string.windscribe_captcha_signup else R.string.windscribe_captcha_signin
        prompt(this, theme, getString(R.string.windscribe_captcha_title), getString(text), getString(R.string.continue_button),
            getString(android.R.string.cancel), body) {
            val answer = input.text.toString().trim()
            if (answer.isNotEmpty()) solved(answer)
        }
    }

    /** Checks for an update and installs it at once. The new version connects again if this one was connected. */
    private fun update(button: TextView) {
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

    private fun setBusy() {
        hideNotice()
        busy = true
        show(Phase.CONNECTING, R.string.state_connecting, getString(R.string.windscribe_setting_up))
        connect.isEnabled = false
    }

    private fun showNotice(message: String) {
        noticeText.text = message
        noticeShown.to(1f)
    }

    private fun hideNotice() = noticeShown.to(0f)

    private fun placeNotice(shown: Float) {
        notice.visibility = if (shown > 0f) View.VISIBLE else View.INVISIBLE
        notice.translationY = -notice.bottom * (1 - shown)
    }

    private fun showError(message: String) { prompt(this, theme, "", message, getString(android.R.string.ok)) }

    private fun showLogs() {
        val text = Native.logs().ifEmpty { getString(R.string.no_logs) }
        val log = ScrollView(this).apply {
            background = Fill(dp(INNER)) { theme.ground }
            addView(label(context, text, 11f, theme.text, Typeface.MONOSPACE).apply {
                setTextIsSelectable(true)
                setPadding(px(INNER), px(INNER), px(INNER), px(INNER))
            })
        }
        prompt(this, theme, getString(R.string.diagnostic_log), "", getString(android.R.string.ok), getString(R.string.copy), log, otherwise = {
            getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Mustela VPN log", text))
        })
    }

    // Status -----------------------------------------------------------------

    private var lastError = ""

    private fun refresh() {
        if (busy) return
        val reply = JSONObject(Native.status())
        state = reply.optString("state", "disconnected")
        val exit = if (state == "connected") reply else JSONObject()
        val (exitCountry, exitCity) = exit.optString("country") to exit.optString("city")
        if (exitCountry != country || exitCity != city) { country = exitCountry; city = exitCity; showRegion() }
        val id = reply.optString("provider").ifEmpty { settings.provider }
        val title = if (id == "auto") getString(R.string.fastest_provider) else provider(id).getString("title")
        when {
            state == "connected" -> show(Phase.ONLINE, R.string.state_connected, reply.getString("route"))
            // The network or server went away and the tunnel is coming back;
            // a kill switch, if on, blocks traffic meanwhile.
            state == "reconnecting" || (state == "disconnected" && settings.wanted) ->
                show(Phase.CONNECTING, R.string.state_reconnecting, getString(R.string.reaching, title))
            state == "connecting" -> show(Phase.CONNECTING, R.string.state_connecting, getString(R.string.reaching, title))
            reply.optBoolean("kill_switch") -> show(Phase.IDLE, R.string.state_blocked, getString(R.string.blocked_line))
            else -> show(Phase.IDLE, R.string.state_disconnected, getString(R.string.disconnected_line))
        }
        // Holding the line under the status shows the whole route, as the desktop does on hover.
        lineText.explain(stateText.text.toString(), if (state in ACTIVE_STATES && state != "connecting") reply.optString("route") else chosenRoute())
        showTailscale(reply.getJSONObject("tailscale"))
        showKillSwitch(reply.optBoolean("kill_switch"))
        val seconds = reply.optLong("connected_seconds")
        clock.text = if (state == "connected") String.format(Locale.ROOT, "%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60) else ""
        if (state in ACTIVE_STATES) { hideNotice(); lastError = "" } else {
            // The last failure, until the next connect clears it.
            val message = reply.optString("message")
            if (message.isNotEmpty() && message != lastError) showNotice(message)
            lastError = message
        }
        if (reply.optBoolean("windscribe_captcha") && state == "connected") showWaitingCaptcha()
    }

    /** Android only says whether it blocks while this app has an interface up; otherwise the row shows no state. */
    private fun showKillSwitch(old: Boolean) {
        val lockdown = MustelaVpnService.lockdown
        killSwitchRow.value = when {
            lockdown -> getString(R.string.kill_switch_on)
            state == "connected" || state == "reconnecting" -> getString(R.string.kill_switch_off)
            else -> ""
        }
        if (old && lockdown) dropOldKillSwitch()
    }

    private fun showTailscale(tailscale: JSONObject) {
        val (value, detail) = when (tailscale.getString("state")) {
            "waiting" -> R.string.tailscale_waiting to getString(R.string.tailscale_waiting_note)
            "connecting" -> R.string.state_connecting to getString(R.string.tailscale_connecting_note)
            "sign_in" -> R.string.tailscale_sign_in to ""
            "connected" -> R.string.state_connected to getString(R.string.tailscale_connected_note, tailscale.getString("address"))
            "failed" -> R.string.tailscale_failed to tailscale.getString("message")
            else -> 0 to ""
        }
        tailscaleRow.visibility = shownIf(value != 0)
        if (value == 0) return
        if (tailscaleRow.value.toString() != getString(value)) tailscaleRow.value = getString(value)
        val url = tailscale.optString("url")
        tailscaleRow.setOnClickListener {
            if (url.isEmpty()) prompt(this, theme, getString(R.string.tailscale), detail, getString(android.R.string.ok))
            else try { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: Exception) { showError(url) }
        }
    }

    private fun show(phase: Phase, text: Int, line: String) {
        ferret.phase = phase
        burrow.phase = phase
        green.to(if (phase == Phase.ONLINE) 1f else 0f)
        if (stateText.text != getString(text)) stateText.setText(text)
        if (lineText.text != line) lineText.text = line
        connect.isEnabled = true
        connect.main = phase == Phase.IDLE
        val (name, action) = when (phase) {
            Phase.IDLE -> R.string.connect to R.string.connect_vpn
            Phase.CONNECTING -> R.string.cancel to R.string.cancel_connection
            Phase.ONLINE -> R.string.disconnect to R.string.disconnect_vpn
        }
        if (connect.text != getString(name)) connect.setText(name)
        connect.contentDescription = getString(action)
    }

    /** What a connect would use, worded as the line is while connected. */
    private fun chosenRoute(): String =
        JSONObject(Native.request("route_summary", settings.provider, settings.options())).optString("route")
}

/** The space around a page and between its cards. */
private const val EDGE = 16f
private const val GAP = 12f
/** The space around the notice. */
private const val NOTICE_EDGE = 8f
