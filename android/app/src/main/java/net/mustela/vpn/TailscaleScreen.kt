package net.mustela.vpn

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.text.InputType
import android.view.GestureDetector
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.LinearLayout
import android.widget.ScrollView
import org.json.JSONObject
import kotlin.math.abs

/**
 * The Tailscale screen, which slides in from the right of the Settings page. [switches] are the on/off rows, the main one
 * first. The library (tailnet.rs) checks and keeps everything typed here, and [show] takes it from the library's status.
 */
@SuppressLint("ViewConstructor")
class TailscaleScreen(context: Context, private val theme: Theme, switches: List<View>, back: () -> Unit) : LinearLayout(context) {
    private val status = OptionRow(context, theme, context.getString(R.string.status), Icon.RIGHT)
    private val name = option(R.string.tailscale_name, R.string.tailscale_name_note, "name")
    private val address = OptionRow(context, theme, context.getString(R.string.tailscale_address), Icon.RIGHT)
    private val networks = option(R.string.tailscale_networks, R.string.tailscale_networks_note, "networks")
    private val server = option(R.string.tailscale_server, R.string.tailscale_server_note, "server")
    private val key = option(R.string.tailscale_key, R.string.tailscale_key_note, "key")
    private val signOut = label(context, context.getString(R.string.tailscale_sign_out), 16f, theme.accentText, Theme.SEMIBOLD).apply {
        gravity = Gravity.CENTER_VERTICAL
        minHeight = dpi(48f)
        setPadding(dpi(INNER), 0, dpi(INNER), 0)
        background = Fill(dp(INNER)) { pressed -> if (pressed) theme.press else 0 }
        isFocusable = true
        setOnClickListener {
            prompt(context, theme, text.toString(), context.getString(R.string.tailscale_sign_out_note), text.toString(),
                context.getString(android.R.string.cancel)) { set("sign_out", "") }
        }
    }
    private var shown = ""
    /** Its state in a word or two. */
    var state = ""
        private set

    /** A quick swipe to the right goes back. */
    private val swipe = GestureDetector(context, object : GestureDetector.SimpleOnGestureListener() {
        override fun onFling(first: MotionEvent?, last: MotionEvent, speedX: Float, speedY: Float): Boolean {
            if (speedX > dp(500f) && speedX > 2 * abs(speedY)) back()
            return false
        }
    })

    init {
        orientation = VERTICAL
        // Nothing behind it takes its touches.
        isClickable = true
        addView(LinearLayout(context).apply {
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dpi(16f), dpi(12f), dpi(16f), 0)
            addView(backButton(context, theme, back), LayoutParams(dpi(48f), dpi(48f)))
            addView(label(context, context.getString(R.string.tailscale), 22f, theme.text, Theme.BOLD).apply { setPadding(dpi(14f), 0, 0, 0) })
        })
        val page = LinearLayout(context).apply { orientation = VERTICAL; setPadding(dpi(16f), dpi(4f), dpi(16f), dpi(16f)) }
        for (rows in listOf(listOf(switches.first(), status), listOf(name, address, networks) + switches.drop(1), listOf(server, key, signOut))) {
            page.addView(card(context, theme).apply { rows.forEach(::addView) }, LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { topMargin = dpi(12f) })
        }
        addView(ScrollView(context).apply { isVerticalScrollBarEnabled = false; addView(page) }, LayoutParams(MATCH_PARENT, 0, 1f))
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean { swipe.onTouchEvent(event); return super.dispatchTouchEvent(event) }

    /** Shows the library's status of Tailscale. */
    fun show(tailscale: JSONObject) {
        // It comes every second and is mostly the same.
        if (tailscale.toString() == shown) return
        shown = tailscale.toString()
        val phase = tailscale.getString("state")
        val (value, detail) = when (phase) {
            "waiting" -> R.string.tailscale_waiting to context.getString(R.string.tailscale_waiting_note)
            "connecting" -> R.string.state_connecting to context.getString(R.string.tailscale_connecting_note)
            "sign_in" -> R.string.tailscale_sign_in to ""
            "connected" -> R.string.state_connected to context.getString(R.string.tailscale_connected_note, tailscale.getString("address"))
            "failed" -> R.string.tailscale_failed to tailscale.getString("message")
            else -> R.string.tailscale_off to ""
        }
        state = context.getString(value)
        status.value = state
        status.visibility = shownIf(phase != "off")
        address.value = tailscale.optString("address")
        address.visibility = shownIf(address.value.isNotEmpty())
        address.setOnClickListener {
            prompt(context, theme, context.getString(R.string.tailscale_address), detail, context.getString(android.R.string.ok),
                context.getString(R.string.copy), otherwise = { copy(context, address.value) })
        }
        val url = tailscale.optString("url")
        status.setOnClickListener {
            if (url.isEmpty()) say(detail)
            else try { context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) } catch (_: Exception) { say(url) }
        }
        for ((row, id, standard) in listOf(
            Triple(name, "name", tailscale.getString("default_name")),
            Triple(networks, "networks", context.getString(R.string.tailscale_none)),
            Triple(server, "server", context.getString(R.string.tailscale)),
        )) {
            row.tag = tailscale.getString(id)
            row.value = tailscale.getString(id).removePrefix("https://").removeSuffix("/").ifEmpty { standard }
        }
        key.visibility = shownIf(phase == "sign_in" || phase == "failed")
        signOut.visibility = shownIf(phase == "connected" || phase == "failed" || phase == "waiting")
    }

    /** A row for something to type. Its tag is what the library has. */
    private fun option(title: Int, note: Int, id: String) = OptionRow(context, theme, context.getString(title), Icon.RIGHT).apply {
        setOnClickListener {
            val input = field(context, theme, context.getString(title)).apply {
                inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or
                    if (id == "key") InputType.TYPE_TEXT_VARIATION_PASSWORD else InputType.TYPE_TEXT_VARIATION_URI
                setText(tag as? String ?: "")
                setSelection(text.length)
            }
            prompt(context, theme, context.getString(title), context.getString(note), context.getString(R.string.save),
                context.getString(android.R.string.cancel), input) { set(id, input.text.toString()) }
        }
    }

    private fun set(id: String, value: String) {
        val reply = JSONObject(Native.request("tailscale", id, value))
        if (!reply.optBoolean("ok")) say(reply.optString("message"))
    }

    private fun say(text: String) { prompt(context, theme, "", text, context.getString(android.R.string.ok)) }

    private fun shownIf(condition: Boolean) = if (condition) VISIBLE else GONE
}
