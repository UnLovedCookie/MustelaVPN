package net.mustela.vpn

import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import org.json.JSONObject
import kotlin.properties.ReadOnlyProperty

/** The library's colors (core/src/design.rs) for the system's light or dark theme. Connected, they turn green. */
class Theme(context: Context, design: JSONObject) {
    val dark = context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
    /** How green the app is: 0 while disconnected, 1 once connected. */
    var connected = 0f

    private val name = if (dark) "dark" else "light"
    private val plain = design.getJSONObject(name)
    private val green = design.getJSONObject("${name}_on")

    val ground by shade("ground")
    val hole by shade("hole")
    val surface by shade("surface")
    val menu by shade("menu")
    val text by shade("text")
    val muted by shade("muted")
    val off by shade("off")
    val accent by shade("accent")
    val ink by shade("ink")
    val accentText by shade("accent_text")
    val idle by shade("idle")
    val busy by shade("busy")
    val dots by shade("dots")
    val near by shade("near")
    val deep by shade("deep")
    val lip by shade("lip")
    /** Over a card: the chosen row, and one that is pressed. */
    val pick get() = fade(accentText, 0.11f)
    val press get() = fade(text, 0.08f)

    private fun shade(key: String): ReadOnlyProperty<Theme, Int> {
        val opaque = 0xff shl 24
        val from = plain.getInt(key) or opaque
        val to = green.getInt(key) or opaque
        return ReadOnlyProperty { theme, _ -> mix(from, to, theme.connected) }
    }

    companion object {
        /** How long everything takes to change color when the VPN's state does, in milliseconds. */
        const val STATE = 600L

        val REGULAR: Typeface = Typeface.create(Typeface.DEFAULT, 400, false)
        val SEMIBOLD: Typeface = Typeface.create(Typeface.DEFAULT, 600, false)
        val BOLD: Typeface = Typeface.create(Typeface.DEFAULT, 700, false)

        fun mix(from: Int, to: Int, t: Float): Int {
            fun part(a: Int, b: Int) = (a + (b - a) * t + 0.5f).toInt()
            return Color.rgb(part(Color.red(from), Color.red(to)), part(Color.green(from), Color.green(to)), part(Color.blue(from), Color.blue(to)))
        }

        fun fade(color: Int, opacity: Float): Int =
            Color.argb((255 * opacity).toInt().coerceIn(0, 255), Color.red(color), Color.green(color), Color.blue(color))
    }
}
