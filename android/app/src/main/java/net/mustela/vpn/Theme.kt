package net.mustela.vpn

import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface

/**
 * The desktop app's colors (ui/src/theme.rs): the system's light or dark
 * palette with the mint accent on top.
 */
object Brand {
    val ACCENT = Color.rgb(0x9e, 0xcf, 0xb0)
    val ACCENT_INK = Color.rgb(0x15, 0x27, 0x1e)
    val NOTICE_BORDER = Color.rgb(0xa3, 0x66, 0x79)
    val MISSING = Color.rgb(0x9b, 0x3e, 0x51)
    val MISSING_BORDER = Color.rgb(0xe4, 0x91, 0xa0)
    val MISSING_INK = Color.rgb(0xff, 0xe7, 0xeb)
    val CONNECTING = Color.rgb(0xf3, 0xdd, 0xa3)
    val CONNECTING_INK = Color.rgb(0x51, 0x43, 0x29)
    val KNOB_ON = Color.rgb(0x14, 0x28, 0x22)

    val REGULAR: Typeface = Typeface.create(Typeface.DEFAULT, 400, false)
    val MEDIUM: Typeface = Typeface.create(Typeface.DEFAULT, 500, false)
    val SEMIBOLD: Typeface = Typeface.create(Typeface.DEFAULT, 600, false)
    val BOLD: Typeface = Typeface.create(Typeface.DEFAULT, 700, false)
}

class Palette private constructor(
    val window: Int, val text: Int, val base: Int, val alternate: Int,
    val button: Int, val mid: Int, val link: Int,
) {
    val cardBorder = blend(text, window, 27)
    val muted = blend(text, window, 65)
    val dark = Color.luminance(window) < 0.5f

    companion object {
        fun of(context: Context): Palette {
            val night = context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK ==
                Configuration.UI_MODE_NIGHT_YES
            return if (night) Palette(
                window = Color.rgb(0x20, 0x23, 0x26), text = Color.rgb(0xfc, 0xfc, 0xfc),
                base = Color.rgb(0x14, 0x16, 0x18), alternate = Color.rgb(0x29, 0x2c, 0x30),
                button = Color.rgb(0x29, 0x2c, 0x30), mid = Color.rgb(0x5f, 0x63, 0x68),
                link = Color.rgb(0x1d, 0x99, 0xf3),
            ) else Palette(
                window = Color.rgb(0xef, 0xf0, 0xf1), text = Color.rgb(0x23, 0x26, 0x29),
                base = Color.rgb(0xff, 0xff, 0xff), alternate = Color.rgb(0xf7, 0xf7, 0xf7),
                button = Color.rgb(0xfc, 0xfc, 0xfc), mid = Color.rgb(0xa8, 0xab, 0xb0),
                link = Color.rgb(0x29, 0x80, 0xb9),
            )
        }

        /** Mixes [weight] percent of [foreground] into [background]. */
        fun blend(foreground: Int, background: Int, weight: Int): Int {
            fun mix(a: Int, b: Int) = (a * weight + b * (100 - weight)) / 100
            return Color.rgb(mix(Color.red(foreground), Color.red(background)),
                mix(Color.green(foreground), Color.green(background)),
                mix(Color.blue(foreground), Color.blue(background)))
        }

        /** Qt's QColor::lighter, as the desktop uses it for hover outlines. */
        fun lighter(color: Int, factor: Int): Int {
            val hsv = FloatArray(3)
            Color.colorToHSV(color, hsv)
            val value = hsv[2] * factor / 100f
            if (value > 1f) hsv[1] = (hsv[1] - (value - 1f)).coerceAtLeast(0f)
            hsv[2] = value.coerceAtMost(1f)
            return Color.HSVToColor(Color.alpha(color), hsv)
        }

        fun withAlpha(color: Int, opacity: Float): Int =
            Color.argb((Color.alpha(color) * opacity).toInt().coerceIn(0, 255), Color.red(color), Color.green(color), Color.blue(color))
    }
}
