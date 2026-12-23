package net.mustela.vpn

import android.app.Dialog
import android.content.Context
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView

/** [content] on a card over the dimmed app: in the middle, or as a sheet at the bottom. */
private fun popup(context: Context, content: View, sheet: Boolean) = Dialog(context, if (sheet) R.style.Sheet else R.style.Popup).apply {
    setContentView(FrameLayout(context).apply {
        setPadding(dpi(16f), dpi(16f), dpi(16f), dpi(16f))
        // A tap beside the card closes it.
        setOnClickListener { cancel() }
        content.isClickable = true
        addView(content)
    })
    window!!.setLayout(MATCH_PARENT, WRAP_CONTENT)
    if (sheet) window!!.setGravity(Gravity.BOTTOM)
    show()
}

/** Lets the user pick one of [labels]. Those in [unavailable] are shown but cannot be picked. */
internal fun menu(context: Context, theme: Theme, labels: List<String>, current: Int, unavailable: Set<Int>, chosen: (Int) -> Unit) {
    val list = ChoiceList(context, theme)
    val card = card(context, theme)
    card.addView(ScrollView(context).apply { isVerticalScrollBarEnabled = false; addView(list) })
    val dialog = popup(context, card, sheet = true)
    labels.forEachIndexed { index, text ->
        list.addView(ChoiceRow(context, theme, 48f).apply {
            names(theme, text)
            addView(check)
            isEnabled = index !in unavailable
            setOnClickListener { dialog.dismiss(); if (index != current) chosen(index) }
        })
    }
    list.choose(current)
}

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
    val dialog = popup(context, card, sheet = false)
    fun button(text: String, main: Boolean, clicked: () -> Unit) = buttons.addView(Button(context, theme, text, main, 48f).apply {
        setOnClickListener { dialog.dismiss(); clicked() }
    }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = if (main && other != null) buttons.dpi(8f) else 0 })
    if (other != null) button(other, false, otherwise)
    button(accept, true, accepted)
    return dialog
}
