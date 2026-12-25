package net.mustela.vpn

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Canvas
import android.graphics.ColorFilter
import android.graphics.Outline
import android.graphics.Paint
import android.graphics.Path
import android.graphics.PixelFormat
import android.graphics.Rect
import android.graphics.RectF
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.os.Build
import android.os.SystemClock
import android.text.SpannableStringBuilder
import android.text.TextUtils
import android.text.style.ImageSpan
import android.view.Gravity
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.ViewGroup
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.accessibility.AccessibilityNodeInfo
import android.view.animation.DecelerateInterpolator
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import java.util.Locale
import kotlin.math.abs

/*
 * The desktop app's controls (ui/src/widgets.rs) at touch size. They read
 * their colors from the theme whenever they draw, so `repaint` is all it
 * takes when the app turns green.
 */

/** The rounding of cards and buttons, of what lies inside a card, and the space between the two. */
internal const val OUTER = 16f
internal const val INNER = 12f
internal const val INSET = 4f

internal fun View.dp(value: Float): Float = value * resources.displayMetrics.density
internal fun View.dpi(value: Float): Int = (dp(value) + 0.5f).toInt()

internal fun View.repaint() {
    invalidate()
    if (this is ViewGroup) for (index in 0 until childCount) getChildAt(index).repaint()
}

/** Moves a number to a new value, fast at first and then settling. */
internal class Tween(start: Float, private val millis: Long, private val changed: (Float) -> Unit) {
    var value = start
        private set
    private var target = start
    private var animator: ValueAnimator? = null

    fun to(target: Float) {
        if (target == this.target) return
        this.target = target
        animator?.cancel()
        animator = ValueAnimator.ofFloat(value, target).apply {
            duration = millis
            interpolator = DecelerateInterpolator(1.5f)
            addUpdateListener { value = it.animatedValue as Float; changed(value) }
            start()
        }
    }

    fun snap(target: Float) {
        animator?.cancel()
        this.target = target
        value = target
        changed(target)
    }
}

/** Goes through [values] as [t] goes from 0 to 1, easing in and out between each two. */
internal fun keyframes(t: Float, vararg values: Float): Float {
    val at = t.coerceIn(0f, 1f) * (values.size - 1)
    val index = at.toInt().coerceAtMost(values.size - 2)
    val part = at - index
    return values[index] + (values[index + 1] - values[index]) * part * part * (3 - 2 * part)
}

/** A rounded background whose color is looked up when it draws. */
internal class Fill(private val radius: Float, private val color: (pressed: Boolean) -> Int) : Drawable() {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    override fun draw(canvas: Canvas) {
        paint.color = color(android.R.attr.state_pressed in state)
        canvas.drawRoundRect(RectF(bounds), radius, radius, paint)
    }
    /** The shape of the shadow under a view with an elevation. */
    override fun getOutline(outline: Outline) = outline.setRoundRect(bounds, radius)
    override fun isStateful() = true
    override fun onStateChange(state: IntArray): Boolean { invalidateSelf(); return true }
    override fun setAlpha(alpha: Int) {}
    override fun setColorFilter(filter: ColorFilter?) {}
    @Deprecated("Deprecated in Java")
    override fun getOpacity() = PixelFormat.TRANSLUCENT
}

/** The desktop's icons (ui/src/theme.rs), as lines on a 24 by 24 grid. */
enum class Icon(vararg val lines: FloatArray) {
    BOLT(floatArrayOf(13f, 3f, 5f, 13.5f, 11f, 13.5f, 10f, 21f, 18f, 10.5f, 12f, 10.5f, 13f, 3f)),
    SHIELD(floatArrayOf(12f, 3f, 19.5f, 6f, 19.5f, 11.5f, 18.9f, 14.7f, 17.4f, 17.4f, 15f, 19.5f, 12f, 21f,
        9f, 19.5f, 6.6f, 17.4f, 5.1f, 14.7f, 4.5f, 11.5f, 4.5f, 6f, 12f, 3f)),
    PIN(floatArrayOf(12f, 21f, 9.2f, 18.1f, 7f, 15.3f, 5.5f, 12.6f, 5f, 10f, 5.3f, 7.8f, 6.3f, 5.9f, 7.9f, 4.3f,
        9.8f, 3.3f, 12f, 3f, 14.2f, 3.3f, 16.1f, 4.3f, 17.7f, 5.9f, 18.7f, 7.8f, 19f, 10f, 18.5f, 12.6f,
        17f, 15.3f, 14.8f, 18.1f, 12f, 21f),
        floatArrayOf(14.5f, 10f, 14f, 11.5f, 12.8f, 12.4f, 11.2f, 12.4f, 10f, 11.5f, 9.5f, 10f, 10f, 8.5f, 11.2f, 7.6f,
        12.8f, 7.6f, 14f, 8.5f, 14.5f, 10f)),
    GLOBE(floatArrayOf(21f, 12f, 20.6f, 14.8f, 19.3f, 17.3f, 17.3f, 19.3f, 14.8f, 20.6f, 12f, 21f, 9.2f, 20.6f, 6.7f, 19.3f,
        4.7f, 17.3f, 3.4f, 14.8f, 3f, 12f, 3.4f, 9.2f, 4.7f, 6.7f, 6.7f, 4.7f, 9.2f, 3.4f, 12f, 3f,
        14.8f, 3.4f, 17.3f, 4.7f, 19.3f, 6.7f, 20.6f, 9.2f, 21f, 12f),
        floatArrayOf(3f, 12f, 21f, 12f),
        floatArrayOf(12f, 3f, 13.7f, 5.6f, 14.7f, 8.7f, 15f, 12f, 14.7f, 15.3f, 13.7f, 18.4f, 12f, 21f),
        floatArrayOf(12f, 3f, 10.3f, 5.6f, 9.3f, 8.7f, 9f, 12f, 9.3f, 15.3f, 10.3f, 18.4f, 12f, 21f)),
    CHECK(floatArrayOf(5f, 12.5f, 9.5f, 17f, 19f, 7.5f)),
    RIGHT(floatArrayOf(9f, 6f, 15f, 12f, 9f, 18f)),
    DOWN(floatArrayOf(6f, 9f, 12f, 15f, 18f, 9f)),
    BACK(floatArrayOf(15f, 5f, 8f, 12f, 15f, 19f)),
    CLOSE(floatArrayOf(6f, 6f, 18f, 18f), floatArrayOf(18f, 6f, 6f, 18f)),
}

/** The size of the arrow at the end of a row, and of the room for a menu's check over it. */
internal const val ARROW = 14f

/** The flags both apps share (core/src/map.rs), by country code. */
class Flags(context: Context, codes: String) {
    private val codes = codes.split(' ')
    private val density = context.resources.displayMetrics.density
    private val sheet = (context.getDrawable(R.drawable.logo_flags) as BitmapDrawable).bitmap

    /** The flag of [country], 20 by 14 dp with [gap] after it. */
    fun of(country: String, gap: Float = 0f): Drawable? {
        val index = codes.indexOf(country.lowercase(Locale.ROOT))
        return if (index < 0) null else Flag(index % 16 * 64 + 2, index / 16 * 46 + 2, 20 * density, 14 * density, gap * density)
    }

    /** [name] after the flag of [country], when that has one. A screen reader says [spoken] for the flag. */
    fun named(country: String, name: String, spoken: String = ""): CharSequence {
        val flag = of(country, 8f)?.apply { setBounds(0, 0, intrinsicWidth, intrinsicHeight) } ?: return name
        return SpannableStringBuilder("\uFFFC").append(name).apply {
            setSpan(ImageSpan(flag, ImageSpan.ALIGN_CENTER).apply { if (Build.VERSION.SDK_INT >= 30) contentDescription = spoken }, 0, 1, 0)
        }
    }

    private inner class Flag(left: Int, top: Int, private val wide: Float, private val high: Float, private val gap: Float) : Drawable() {
        private val part = Rect(left, top, left + 60, top + 42)
        private val paint = Paint(Paint.FILTER_BITMAP_FLAG)
        override fun getIntrinsicWidth() = (wide + gap).toInt()
        override fun getIntrinsicHeight() = high.toInt()
        override fun draw(canvas: Canvas) =
            canvas.drawBitmap(sheet, part, RectF(0f, 0f, wide, high).apply { offset(bounds.left.toFloat(), bounds.top.toFloat()) }, paint)
        override fun setAlpha(alpha: Int) { paint.alpha = alpha }
        override fun setColorFilter(filter: ColorFilter?) { paint.colorFilter = filter }
        @Deprecated("Deprecated in Java")
        override fun getOpacity() = PixelFormat.TRANSLUCENT
    }
}

/** Draws [icon] at [size] dp in the middle of itself. */
@SuppressLint("ViewConstructor")
class IconView(context: Context, private val icon: Icon, private val size: Float, private val color: () -> Int) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = 1.8f; strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND
    }
    private val path = Path().apply {
        for (line in icon.lines) {
            moveTo(line[0], line[1])
            for (at in 2 until line.size step 2) lineTo(line[at], line[at + 1])
        }
    }
    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) =
        setMeasuredDimension(resolveSize(dpi(size), widthMeasureSpec), resolveSize(dpi(size), heightMeasureSpec))
    override fun onDraw(canvas: Canvas) {
        paint.color = color()
        val scale = dp(size) / 24f
        canvas.translate(width / 2f - 12f * scale, height / 2f - 12f * scale)
        canvas.scale(scale, scale)
        canvas.drawPath(path, paint)
    }
}

internal fun label(context: Context, text: CharSequence, size: Float, color: Int, font: android.graphics.Typeface = Theme.REGULAR) =
    TextView(context).apply { this.text = text; textSize = size; setTextColor(color); typeface = font }

/** The arrow at the top left of a screen that slides in over the app. */
internal fun backButton(context: Context, theme: Theme, back: () -> Unit) = FrameLayout(context).apply {
    background = Fill(dp(INNER)) { pressed -> if (pressed) theme.menu else theme.surface }
    contentDescription = context.getString(R.string.back)
    isFocusable = true
    setOnClickListener { back() }
    addView(IconView(context, Icon.BACK, 24f) { theme.text }, FrameLayout.LayoutParams(MATCH_PARENT, MATCH_PARENT))
}

/** One line to type in, named [name] for a screen reader. */
internal fun field(context: Context, theme: Theme, name: String) = EditText(context).apply {
    setSingleLine()
    setTextColor(theme.text)
    setHintTextColor(theme.muted)
    contentDescription = name
    background = Fill(dp(INNER)) { theme.ground }
    setPadding(dpi(INNER), dpi(12f), dpi(INNER), dpi(12f))
}

/** Rows on a rounded surface. */
internal fun card(context: Context, theme: Theme) = LinearLayout(context).apply { onCard(theme) }
internal fun LinearLayout.onCard(theme: Theme) {
    orientation = LinearLayout.VERTICAL
    background = Fill(dp(OUTER)) { theme.surface }
    setPadding(dpi(INSET), dpi(INSET), dpi(INSET), dpi(INSET))
}

/** Something to tap across the width of a card. */
@SuppressLint("ViewConstructor")
open class Row(context: Context, theme: Theme, height: Float) : LinearLayout(context) {
    init {
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = dpi(height)
        setPadding(dpi(INNER), dpi(4f), dpi(INNER), dpi(4f))
        isClickable = true
        isFocusable = true
        background = Fill(dp(INNER)) { pressed -> if (pressed) theme.press else 0 }
    }
    override fun setEnabled(enabled: Boolean) { super.setEnabled(enabled); alpha = if (enabled) 1f else 0.5f }

    /** A name that takes the room left in the row, with a line under it unless [note] is empty. */
    fun names(theme: Theme, name: CharSequence, note: CharSequence = "") {
        val column = LinearLayout(context).apply { orientation = VERTICAL }
        column.addView(label(context, name, 16f, theme.text, Theme.SEMIBOLD))
        if (note.isNotEmpty()) column.addView(label(context, note, 13f, theme.muted))
        addView(column, LayoutParams(0, WRAP_CONTENT, 1f).apply { marginEnd = dpi(8f) })
    }
}

/** One of several choices. Whoever builds it places [check], which shows while it is the chosen one. */
@SuppressLint("ViewConstructor")
class ChoiceRow(context: Context, theme: Theme, height: Float) : Row(context, theme, height) {
    val check = IconView(context, Icon.CHECK, 22f) { theme.accentText }
    var chosen = false
        set(value) { field = value; check.visibility = if (value) VISIBLE else INVISIBLE }
    override fun onInitializeAccessibilityNodeInfo(info: AccessibilityNodeInfo) {
        super.onInitializeAccessibilityNodeInfo(info)
        info.className = android.widget.RadioButton::class.java.name
        info.isCheckable = true
        @Suppress("DEPRECATION")
        info.isChecked = chosen
    }
}

/** Choice rows with a highlight that glides to the chosen one. */
@SuppressLint("ViewConstructor")
class ChoiceList(context: Context, private val theme: Theme) : LinearLayout(context) {
    private val glide = Tween(0f, 320) { invalidate() }
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)

    init { orientation = VERTICAL; setWillNotDraw(false) }

    fun choose(index: Int) {
        for (at in 0 until childCount) (getChildAt(at) as ChoiceRow).chosen = at == index
        if (isLaidOut) glide.to(index.toFloat()) else glide.snap(index.toFloat())
    }

    override fun onDraw(canvas: Canvas) {
        val from = getChildAt(glide.value.toInt()) ?: return
        val to = getChildAt(glide.value.toInt() + 1) ?: from
        val t = glide.value % 1f
        paint.color = theme.pick
        canvas.drawRoundRect(from.left.toFloat(), from.top + (to.top - from.top) * t, from.right.toFloat(),
            from.bottom + (to.bottom - from.bottom) * t, dp(INNER), dp(INNER), paint)
    }
}

/** A name on the left and the current choice on the right. */
@SuppressLint("ViewConstructor")
class OptionRow(context: Context, theme: Theme, name: CharSequence, icon: Icon, height: Float = 48f, main: Boolean = false) : Row(context, theme, height) {
    private val choice = label(context, "", 16f, theme.text, Theme.SEMIBOLD).apply {
        gravity = Gravity.END; maxLines = 1; ellipsize = TextUtils.TruncateAt.END
    }
    var value: CharSequence by choice::text

    init {
        addView(if (main) label(context, name, 16f, theme.text, Theme.SEMIBOLD) else label(context, name, 16f, theme.muted))
        addView(choice, LayoutParams(0, WRAP_CONTENT, 1f).apply { marginStart = dpi(12f); marginEnd = dpi(8f) })
        addView(IconView(context, icon, ARROW) { theme.muted })
    }
}

/** A setting that is on or off. The whole row switches it. */
@SuppressLint("ViewConstructor")
class SwitchRow(context: Context, private val theme: Theme, private val name: String, note: String, on: Boolean,
                switched: (Boolean) -> Unit) : Row(context, theme, 56f) {
    private var on = on
        set(value) { field = value; slide.to(if (value) 1f else 0f); describe() }
    private val slide = Tween(if (on) 1f else 0f, 200) { invalidate() }
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)

    init {
        setWillNotDraw(false)
        names(theme, name, note)
        // Room for the switch, which the row draws.
        addView(View(context), LayoutParams(dpi(WIDTH), 1))
        describe()
        setOnClickListener { this.on = !this.on; switched(this.on) }
    }

    private fun describe() { contentDescription = "$name, ${context.getString(if (on) R.string.on else R.string.off)}" }

    override fun onDraw(canvas: Canvas) {
        val right = width - paddingRight.toFloat()
        val track = RectF(right - dp(WIDTH), height / 2f - dp(14f), right, height / 2f + dp(14f))
        val knob = track.height() / 2
        paint.color = Theme.mix(theme.off, theme.accent, slide.value)
        canvas.drawRoundRect(track, knob, knob, paint)
        paint.color = Theme.mix(0xffffff, theme.ink, slide.value)
        canvas.drawCircle(track.left + knob + (track.width() - 2 * knob) * slide.value, track.centerY(), knob - dp(3f), paint)
    }

    private companion object { const val WIDTH = 48f }
}

/** A filled button: mint when it is the [main] thing to do. */
@SuppressLint("ViewConstructor", "AppCompatCustomView")
class Button(context: Context, private val theme: Theme, text: CharSequence, main: Boolean, height: Float = 56f) : TextView(context) {
    var main = main
        set(value) { field = value; primary.to(if (value) 1f else 0f) }
    /** How far it has the main button's colors. */
    private val primary = Tween(if (main) 1f else 0f, Theme.STATE) { restyle() }

    init {
        this.text = text
        textSize = 17f
        typeface = Theme.BOLD
        gravity = Gravity.CENTER
        minHeight = dpi(height)
        setPadding(dpi(16f), 0, dpi(16f), 0)
        isClickable = true
        isFocusable = true
        background = Fill(dp(if (height < 56f) INNER else OUTER)) { pressed ->
            val fill = Theme.mix(theme.menu, theme.accent, primary.value)
            if (pressed) Theme.mix(fill, theme.text, 0.12f) else fill
        }
        restyle()
    }

    override fun setEnabled(enabled: Boolean) { super.setEnabled(enabled); alpha = if (enabled) 1f else 0.5f }
    private fun restyle() { setTextColor(Theme.mix(theme.text, theme.ink, primary.value)); invalidate() }
    override fun getAccessibilityClassName(): CharSequence = android.widget.Button::class.java.name
}

/**
 * The tabs at the bottom. The box under the current one follows the pages, and the titles change color where it is.
 * A finger can also drag the box: [dragged] reports where to, until [dropped].
 */
@SuppressLint("ViewConstructor")
class TabBar(
    context: Context, private val theme: Theme, private val titles: List<String>,
    chosen: (Int) -> Unit, private val dragged: (Float) -> Unit, private val dropped: () -> Unit,
) : LinearLayout(context) {
    /** 1.5 is halfway from the second tab to the third. */
    var position = 0f
        set(value) { field = value; invalidate() }
    private val fill = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ink = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        textAlign = Paint.Align.CENTER; typeface = Theme.SEMIBOLD
        textSize = android.util.TypedValue.applyDimension(android.util.TypedValue.COMPLEX_UNIT_SP, 14f, resources.displayMetrics)
    }
    private val box = Path()
    private val slop = ViewConfiguration.get(context).scaledTouchSlop
    private var downX = 0f
    private var dragging = false

    init {
        onCard(theme)
        orientation = HORIZONTAL
        setWillNotDraw(false)
        titles.forEachIndexed { index, title ->
            addView(View(context).apply {
                isFocusable = true
                contentDescription = context.getString(R.string.tab_position, title, index + 1, titles.size)
                setOnClickListener { chosen(index) }
            }, LayoutParams(0, MATCH_PARENT, 1f))
        }
    }

    override fun onInterceptTouchEvent(event: MotionEvent): Boolean { follow(event); return dragging }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean { follow(event); return true }

    private fun follow(event: MotionEvent) {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> { downX = event.x; dragging = false }
            MotionEvent.ACTION_MOVE -> {
                if (abs(event.x - downX) > slop) dragging = true
                val tab = getChildAt(0)
                if (dragging) dragged(((event.x - tab.left) / tab.width - 0.5f).coerceIn(0f, childCount - 1f))
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> if (dragging) { dragging = false; dropped() }
        }
    }

    fun select(index: Int) { for (at in 0 until childCount) getChildAt(at).isSelected = at == index }

    override fun onDraw(canvas: Canvas) {
        val tab = getChildAt(0)
        val left = tab.left + tab.width * position
        box.rewind()
        box.addRoundRect(left, tab.top.toFloat(), left + tab.width, tab.bottom.toFloat(), dp(INNER), dp(INNER), Path.Direction.CW)
        fill.color = theme.accent
        drawTitles(canvas, theme.muted)
        canvas.drawPath(box, fill)
        canvas.save()
        canvas.clipPath(box)
        drawTitles(canvas, theme.ink)
        canvas.restore()
    }

    private fun drawTitles(canvas: Canvas, color: Int) {
        ink.color = color
        val line = height / 2f - (ink.ascent() + ink.descent()) / 2
        titles.forEachIndexed { index, title -> canvas.drawText(title, getChildAt(index).run { left + width / 2f }, line, ink) }
    }
}

enum class Phase { IDLE, CONNECTING, ONLINE }

/** The ferret in its circle. It changes color with the connection. */
@SuppressLint("ViewConstructor")
class Ferret(context: Context, private val theme: Theme) : View(context) {
    private var from = Phase.IDLE
    var phase = Phase.IDLE
        set(value) {
            if (field == value) return
            from = field
            field = value
            // From the size it has. Already connected when the app opened, there is nothing to celebrate.
            size = breath(from)
            since = if (from == Phase.IDLE && value == Phase.ONLINE) 0 else SystemClock.uptimeMillis()
            change.snap(0f); change.to(1f)
            if (value == Phase.ONLINE) { ripple.snap(0f); ripple.to(1f) }
        }
    /** The ferret's size when the phase changed, and when that was. */
    private var size = 1f
    private var since = 0L
    private val change = Tween(1f, Theme.STATE) { invalidate() }
    private val ripple = Tween(1f, 800) { invalidate() }
    private val image = context.getDrawable(R.drawable.logo_mustela)!!.mutate()
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { strokeCap = Paint.Cap.ROUND }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) = setMeasuredDimension(dpi(232f), dpi(172f))

    /** The ferret's size: it shrinks and grows while connecting, and bounces once connected. */
    private fun breath(phase: Phase): Float {
        if (!ValueAnimator.areAnimatorsEnabled()) return 1f
        val passed = (SystemClock.uptimeMillis() - since).toFloat()
        return when (phase) {
            Phase.CONNECTING -> keyframes(passed / 1100 % 1f, 1f, 0.9f, 1f)
            Phase.ONLINE -> keyframes(passed / 750, size, 1.2f, 0.95f, 1f)
            Phase.IDLE -> keyframes(passed / 200, size, 1f)
        }
    }

    /** Its color now, fading from one phase's to the next. */
    val tint get() = Theme.mix(color(from), color(phase), change.value)

    private fun color(phase: Phase) = when (phase) {
        Phase.ONLINE -> theme.accentText
        Phase.CONNECTING -> theme.busy
        Phase.IDLE -> theme.idle
    }

    override fun onDraw(canvas: Canvas) {
        val x = width / 2f
        val y = height / 2f
        paint.style = Paint.Style.FILL
        paint.color = theme.hole
        canvas.drawCircle(x, y, dp(71f), paint)
        val half = dpi(60f)
        image.setBounds(-half, -half, half, half)
        image.setTint(tint)
        val breath = breath(phase)
        canvas.save()
        canvas.translate(x, y)
        canvas.scale(breath, breath)
        image.draw(canvas)
        canvas.restore()
        if (SystemClock.uptimeMillis() - since < 800) postInvalidateOnAnimation()
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dp(3f)
        fun ring(radius: Float, opacity: Float) {
            paint.color = Theme.fade(theme.accentText, opacity)
            canvas.drawCircle(x, y, dp(radius), paint)
        }
        when (phase) {
            Phase.CONNECTING -> {
                paint.color = theme.busy
                val turn = SystemClock.uptimeMillis() % 1100 / 1100f * 360f
                canvas.drawArc(x - dp(77f), y - dp(77f), x + dp(77f), y + dp(77f), turn, 90f, false, paint)
                postInvalidateOnAnimation()
            }
            Phase.ONLINE -> {
                ring(77.5f, change.value)
                if (ripple.value < 1f) ring(77.5f + 35f * ripple.value, 0.7f * (1f - ripple.value))
            }
            Phase.IDLE -> {}
        }
    }
}
