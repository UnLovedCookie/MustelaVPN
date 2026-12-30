package net.mustela.vpn

import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.LinearLayout

/** [card] in the middle of the dimmed app. */
private fun popup(context: Context, card: View) = Dialog(context, R.style.Popup).apply {
    setContentView(FrameLayout(context).apply {
        setPadding(dpi(16f), dpi(16f), dpi(16f), dpi(16f))
        // A tap beside the card closes it.
        setOnClickListener { cancel() }
        card.isClickable = true
        addView(card)
    })
    window!!.setLayout(MATCH_PARENT, WRAP_CONTENT)
    // A card with a field is ready to type in; without one no keyboard appears.
    window!!.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_VISIBLE)
    show()
    card.restoreDefaultFocus()
}

internal fun copy(context: Context, text: CharSequence) =
    context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText("Mustela VPN", text))

/** Shows [text], and [body] under it. [accept] runs [accepted]; [other] is a second button beside it. */
internal fun prompt(context: Context, theme: Theme, title: String, text: String, accept: String, other: String? = null, body: View? = null,
                    otherwise: () -> Unit = {}, accepted: () -> Unit = {}): Dialog {
    val card = card(context, theme)
    val pad = card.dpi(16f)
    card.setPadding(pad, pad, pad, pad)
    fun add(view: View, weight: Float = 0f) = card.addView(view, LinearLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT, weight).apply {
        topMargin = if (card.childCount > 0) card.dpi(12f) else 0
    })
    if (title.isNotEmpty()) add(label(context, title, 19f, theme.text, Theme.BOLD))
    if (text.isNotEmpty()) add(label(context, text, 15f, theme.text))
    if (body != null) add(body, 1f)
    val buttons = LinearLayout(context)
    add(buttons)
    val dialog = popup(context, card)
    fun button(text: String, main: Boolean, clicked: () -> Unit) = buttons.addView(Button(context, theme, text, main, 48f).apply {
        setOnClickListener { dialog.dismiss(); clicked() }
    }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = if (main && other != null) buttons.dpi(8f) else 0 })
    if (other != null) button(other, false, otherwise)
    button(accept, true, accepted)
    return dialog
}
