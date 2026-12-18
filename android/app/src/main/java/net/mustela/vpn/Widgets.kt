package net.mustela.vpn

import android.animation.ArgbEvaluator
import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.drawable.GradientDrawable
import android.text.TextUtils
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.accessibility.AccessibilityNodeInfo
import android.view.animation.DecelerateInterpolator
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.PopupWindow
import android.widget.ScrollView
import android.widget.TextView

/*
 * The desktop app's controls (ui/src/widgets.rs) drawn for touch: the
 * round power button, the navigation pill, provider cards, switches,
 * drop-downs and rounded buttons. Sizes are the desktop's, scaled up to
 * touch targets of at least 48 dp.
 */

internal fun View.dp(value: Float): Float = value * resources.displayMetrics.density
internal fun View.dpi(value: Float): Int = (value * resources.displayMetrics.density + 0.5f).toInt()

internal fun rounded(fill: Int, stroke: Int, radius: Float, width: Int): GradientDrawable =
    GradientDrawable().apply { setColor(fill); cornerRadius = radius; setStroke(width, stroke) }

/** Animates one float toward a target, as the desktop's tween() does. */
private class Tween(private val view: View, start: Float, private val millis: Long = 150) {
    var value = start
        private set
    private var animator: ValueAnimator? = null
    fun to(target: Float) {
        if (animator == null && value == target) return
        animator?.cancel()
        animator = ValueAnimator.ofFloat(value, target).apply {
            duration = millis
            interpolator = DecelerateInterpolator()
            addUpdateListener { value = it.animatedValue as Float; view.invalidate() }
            start()
        }
    }
    fun snap(target: Float) { animator?.cancel(); animator = null; value = target; view.invalidate() }
}

enum class Phase { IDLE, CONNECTING, ONLINE, MISSING }

/** The round power button. It grows slightly while pressed and changes color with the phase. */
class PowerButton(context: Context, private var palette: Palette) : View(context) {
    var phase = Phase.IDLE
        set(value) { if (field != value) { field = value; fadeColors() } }
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val scale = Tween(this, 0.93f)
    private var fill = 0
    private var border = 0
    private var ink = 0
    private val evaluator = ArgbEvaluator()
    private var colorAnimator: ValueAnimator? = null

    init {
        isClickable = true
        isFocusable = true
        val (f, b, i) = target()
        fill = f; border = b; ink = i
    }

    fun setPalette(value: Palette) { palette = value; colorAnimator?.cancel(); target().let { fill = it.first; border = it.second; ink = it.third }; invalidate() }

    private fun target(): Triple<Int, Int, Int> = when (phase) {
        Phase.ONLINE -> Triple(Brand.ACCENT, Brand.ACCENT, Brand.ACCENT_INK)
        Phase.CONNECTING -> Triple(Brand.CONNECTING, Brand.CONNECTING, Brand.CONNECTING_INK)
        Phase.MISSING -> Triple(Brand.MISSING, Brand.MISSING_BORDER, Brand.MISSING_INK)
        Phase.IDLE -> Triple(palette.button, if (isPressed) Brand.ACCENT else palette.cardBorder, palette.text)
    }

    private fun fadeColors() {
        val from = Triple(fill, border, ink)
        val to = target()
        colorAnimator?.cancel()
        colorAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 220
            addUpdateListener {
                val t = it.animatedFraction
                fill = evaluator.evaluate(t, from.first, to.first) as Int
                border = evaluator.evaluate(t, from.second, to.second) as Int
                ink = evaluator.evaluate(t, from.third, to.third) as Int
                invalidate()
            }
            start()
        }
    }

    override fun setPressed(pressed: Boolean) {
        super.setPressed(pressed)
        scale.to(if (pressed) 1f else 0.93f)
        if (phase == Phase.IDLE) fadeColors()
    }

    override fun setEnabled(enabled: Boolean) { super.setEnabled(enabled); alpha = if (enabled) 1f else 0.55f }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val size = dpi(148f)
        setMeasuredDimension(resolveSize(size, widthMeasureSpec), resolveSize(size, heightMeasureSpec))
    }

    override fun onDraw(canvas: Canvas) {
        val cx = width / 2f
        val cy = height / 2f
        val radius = minOf(width, height) / 2f * scale.value - dp(1f)
        paint.style = Paint.Style.FILL
        paint.color = fill
        canvas.drawCircle(cx, cy, radius, paint)
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dp(1.5f)
        paint.color = border
        canvas.drawCircle(cx, cy, radius, paint)
        // The power glyph: an open ring with a bar through the gap.
        val icon = radius * 0.43f
        paint.color = ink
        paint.strokeWidth = dp(3.5f) * scale.value
        paint.strokeCap = Paint.Cap.ROUND
        canvas.drawArc(RectF(cx - icon, cy - icon, cx + icon, cy + icon), -60f, 300f, false, paint)
        canvas.drawLine(cx, cy - icon * 1.2f, cx, cy - icon * 0.15f, paint)
    }

    override fun onInitializeAccessibilityNodeInfo(info: AccessibilityNodeInfo) {
        super.onInitializeAccessibilityNodeInfo(info)
        info.className = android.widget.Button::class.java.name
    }
}

/**
 * The navigation pill: an accent capsule slides to the selected tab. Each
 * tab is its own view, so screen readers announce it and whether it is
 * selected; tabs take their label's width plus an equal share of the rest,
 * as the desktop sizes them.
 */
class PillTabs(context: Context, private var palette: Palette, private val labels: List<String>,
               private val changed: (Int) -> Unit) : LinearLayout(context) {
    var selected = 0
        private set
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val left = Tween(this, 0f, 160)
    private val tabs: List<TextView>

    init {
        orientation = HORIZONTAL
        setWillNotDraw(false)
        val inset = dpi(3f)
        setPadding(inset, inset, inset, inset)
        tabs = labels.mapIndexed { index, label ->
            TextView(context).apply {
                text = label
                textSize = 14f
                typeface = Brand.MEDIUM
                gravity = Gravity.CENTER
                maxLines = 1
                minHeight = dpi(38f)
                isClickable = true
                isFocusable = true
                contentDescription = context.getString(R.string.tab_position, label, index + 1, labels.size)
                setOnClickListener { if (index != selected) { select(index); changed(index) } }
            }.also { addView(it, LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT, 1f)) }
        }
        restyle()
    }

    fun setPalette(value: Palette) { palette = value; restyle(); invalidate() }

    fun select(index: Int, animate: Boolean = true) {
        selected = index
        if (width == 0 || !animate) left.snap(index.toFloat()) else left.to(index.toFloat())
        restyle()
    }

    private fun restyle() {
        tabs.forEachIndexed { index, tab ->
            tab.isSelected = index == selected
            tab.setTextColor(if (index == selected) Brand.ACCENT_INK else palette.muted)
        }
    }

    override fun onDraw(canvas: Canvas) {
        val h = height.toFloat()
        paint.color = palette.alternate
        canvas.drawRoundRect(RectF(0f, 0f, width.toFloat(), h), h / 2, h / 2, paint)
        if (tabs.isEmpty() || tabs[0].width == 0) return
        // Between two tabs while the capsule slides.
        val from = left.value.toInt().coerceIn(0, tabs.size - 1)
        val to = (from + 1).coerceAtMost(tabs.size - 1)
        val t = left.value - from
        val x0 = tabs[from].left + (tabs[to].left - tabs[from].left) * t
        val x1 = tabs[from].right + (tabs[to].right - tabs[from].right) * t
        val inset = paddingTop.toFloat()
        val r = (h - 2 * inset) / 2
        paint.color = Brand.ACCENT
        canvas.drawRoundRect(RectF(x0, inset, x1, h - inset), r, r, paint)
    }
}

/** The desktop's 48×28 switch, drawn at 52×32 dp. */
class SwitchView(context: Context, private var palette: Palette) : View(context) {
    var checked = false
        private set
    private val position = Tween(this, 0f, 125)
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)

    fun setPalette(value: Palette) { palette = value; invalidate() }
    fun setChecked(value: Boolean, animate: Boolean) {
        checked = value
        if (animate) position.to(if (value) 1f else 0f) else position.snap(if (value) 1f else 0f)
    }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) = setMeasuredDimension(dpi(52f), dpi(32f))

    override fun onDraw(canvas: Canvas) {
        val opacity = if (isEnabled) 1f else 0.5f
        val track = if (checked) Brand.ACCENT else palette.window
        val outline = if (checked) Brand.ACCENT else palette.text
        val rect = RectF(dp(1f), dp(1f), width - dp(1f), height - dp(1f))
        val r = rect.height() / 2
        paint.style = Paint.Style.FILL
        paint.color = Palette.withAlpha(track, opacity)
        canvas.drawRoundRect(rect, r, r, paint)
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dp(1.2f)
        paint.color = Palette.withAlpha(outline, opacity)
        canvas.drawRoundRect(rect, r, r, paint)
        paint.style = Paint.Style.FILL
        paint.color = Palette.withAlpha(if (checked) Brand.KNOB_ON else palette.text, opacity)
        val travel = rect.width() - 2 * r
        canvas.drawCircle(rect.left + r + travel * position.value, rect.centerY(), r - dp(4.5f), paint)
    }
}

/** Shared look for rows: a muted note under a label, in the desktop's sizes. */
internal object Text {
    fun label(context: Context, palette: Palette, text: CharSequence, size: Float = 15f) = TextView(context).apply {
        this.text = text; textSize = size; setTextColor(palette.text); typeface = Brand.REGULAR
    }
    fun muted(context: Context, palette: Palette, text: CharSequence, size: Float = 13f) = TextView(context).apply {
        this.text = text; textSize = size; setTextColor(palette.muted); typeface = Brand.REGULAR
    }
}

/** A rounded push button: the desktop's button(), at touch height. */
class PillButton(context: Context, private var palette: Palette, text: CharSequence) : TextView(context) {
    init {
        this.text = text
        textSize = 14f
        typeface = Brand.MEDIUM
        gravity = Gravity.CENTER
        minHeight = dpi(40f)
        setPadding(dpi(18f), 0, dpi(18f), 0)
        isClickable = true
        isFocusable = true
        restyle()
    }
    fun setPalette(value: Palette) { palette = value; restyle() }
    private fun restyle() {
        setTextColor(if (isEnabled) palette.text else palette.mid)
        background = rounded(if (isPressed) palette.alternate else palette.button,
            if (isPressed) Brand.ACCENT else palette.cardBorder, dp(20f), dpi(1f))
    }
    override fun setPressed(pressed: Boolean) { super.setPressed(pressed); restyle() }
    override fun setEnabled(enabled: Boolean) { super.setEnabled(enabled); restyle() }
}

/**
 * A provider row: logo, name, muted tags and a privacy policy link. The
 * selected card gets the accent outline, as on the desktop.
 */
class ProviderCard(context: Context, private var palette: Palette, val id: String, title: String, tags: String,
                   logo: Int?, policy: Boolean, onPolicy: () -> Unit) : LinearLayout(context) {
    var chosen = false
        set(value) { field = value; restyle() }
    private val title: TextView
    private val tags: TextView
    private val link: TextView?
    private val shield: ShieldView?

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = dpi(64f)
        setPadding(dpi(12f), dpi(10f), dpi(10f), dpi(10f))
        isClickable = true
        isFocusable = true
        if (logo != null) {
            addView(ImageView(context).apply { setImageResource(logo); scaleType = ImageView.ScaleType.FIT_CENTER },
                LayoutParams(dpi(32f), dpi(32f)))
            shield = null
        } else {
            shield = ShieldView(context, palette)
            addView(shield, LayoutParams(dpi(32f), dpi(32f)))
        }
        val texts = LinearLayout(context).apply { orientation = VERTICAL }
        this.title = TextView(context).apply {
            text = title; textSize = 16f; typeface = Brand.SEMIBOLD; maxLines = 2
        }
        this.tags = TextView(context).apply { text = tags; textSize = 12f; typeface = Brand.REGULAR; maxLines = 2 }
        texts.addView(this.title)
        if (tags.isNotEmpty()) texts.addView(this.tags)
        addView(texts, LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply { marginStart = dpi(12f) })
        link = if (policy) TextView(context).apply {
            text = context.getString(R.string.privacy_policy)
            textSize = 12f
            paintFlags = paintFlags or Paint.UNDERLINE_TEXT_FLAG
            minHeight = dpi(40f)
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dpi(8f), 0, dpi(2f), 0)
            setOnClickListener { onPolicy() }
        } else null
        link?.let { addView(it) }
        restyle()
    }

    fun setPalette(value: Palette) { palette = value; shield?.setPalette(value); restyle() }

    override fun setEnabled(enabled: Boolean) { super.setEnabled(enabled); alpha = if (enabled) 1f else 0.55f }
    override fun setPressed(pressed: Boolean) { super.setPressed(pressed); restyle() }

    // Read as one choice of several, with whether it is the chosen one.
    override fun onInitializeAccessibilityNodeInfo(info: AccessibilityNodeInfo) {
        super.onInitializeAccessibilityNodeInfo(info)
        info.className = android.widget.RadioButton::class.java.name
        info.isCheckable = true
        @Suppress("DEPRECATION")
        info.isChecked = chosen
    }

    private fun restyle() {
        val outline = if (chosen) Brand.ACCENT else palette.cardBorder
        background = rounded(if (chosen) palette.alternate else palette.base,
            if (isPressed) Palette.lighter(outline, 135) else outline, dp(14f), dpi(1f))
        title.setTextColor(palette.text)
        tags.setTextColor(palette.muted)
        link?.setTextColor(palette.link)
        isSelected = chosen
    }
}

/** The shield the desktop draws for Automatic and VPN Default, which have no logo. */
class ShieldView(context: Context, private var palette: Palette) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeJoin = Paint.Join.ROUND; strokeCap = Paint.Cap.ROUND }
    fun setPalette(value: Palette) { palette = value; invalidate() }
    override fun onDraw(canvas: Canvas) {
        val w = width.toFloat(); val h = height.toFloat()
        paint.color = palette.text
        paint.strokeWidth = dp(2.2f)
        val shield = Path().apply {
            moveTo(w * 0.5f, h * 0.1f)
            lineTo(w * 0.85f, h * 0.24f)
            cubicTo(w * 0.85f, h * 0.6f, w * 0.7f, h * 0.8f, w * 0.5f, h * 0.92f)
            cubicTo(w * 0.3f, h * 0.8f, w * 0.15f, h * 0.6f, w * 0.15f, h * 0.24f)
            close()
        }
        canvas.drawPath(shield, paint)
        val check = Path().apply { moveTo(w * 0.35f, h * 0.5f); lineTo(w * 0.46f, h * 0.62f); lineTo(w * 0.66f, h * 0.38f) }
        canvas.drawPath(check, paint)
    }
}

/**
 * A drop-down: the desktop's rounded box with a chevron, opening a rounded
 * list under it. Items in [unavailable] are dimmed and cannot be picked.
 */
class ComboBox(context: Context, private var palette: Palette, private val chosen: (Int) -> Unit) : TextView(context) {
    var items: List<String> = emptyList()
        private set
    var current = 0
        private set
    private var unavailable: Set<Int> = emptySet()
    private val chevron = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE; strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND }
    private var popup: PopupWindow? = null

    init {
        textSize = 14f
        typeface = Brand.REGULAR
        maxLines = 1
        ellipsize = TextUtils.TruncateAt.END
        gravity = Gravity.CENTER_VERTICAL
        minHeight = dpi(42f)
        setPadding(dpi(14f), 0, dpi(34f), 0)
        isClickable = true
        isFocusable = true
        setOnClickListener { open() }
        restyle()
    }

    fun setPalette(value: Palette) { palette = value; restyle() }

    fun set(items: List<String>, current: Int, unavailable: Set<Int> = emptySet()) {
        this.items = items
        this.current = current.coerceIn(0, (items.size - 1).coerceAtLeast(0))
        this.unavailable = unavailable
        text = items.getOrElse(this.current) { "" }
        contentDescription = text
    }

    override fun setEnabled(enabled: Boolean) { super.setEnabled(enabled); restyle() }

    private fun restyle(open: Boolean = popup?.isShowing == true) {
        setTextColor(if (isEnabled) palette.text else palette.mid)
        background = rounded(if (open) palette.alternate else palette.button,
            if (open) Brand.ACCENT else palette.cardBorder, dp(21f), dpi(1f))
        invalidate()
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        chevron.color = if (isEnabled) palette.text else palette.mid
        chevron.strokeWidth = dp(1.6f)
        val cx = width - dp(18f)
        val cy = height / 2f
        val path = Path().apply { moveTo(cx - dp(4f), cy - dp(2f)); lineTo(cx, cy + dp(2f)); lineTo(cx + dp(4f), cy - dp(2f)) }
        canvas.drawPath(path, chevron)
    }

    private fun open() {
        if (items.size < 2) return
        val list = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dpi(4f), dpi(4f), dpi(4f), dpi(4f))
        }
        items.forEachIndexed { index, item ->
            val available = index !in unavailable
            list.addView(TextView(context).apply {
                text = item
                textSize = 14f
                typeface = if (index == current) Brand.SEMIBOLD else Brand.REGULAR
                setTextColor(if (available) palette.text else palette.mid)
                minHeight = dpi(44f)
                gravity = Gravity.CENTER_VERTICAL
                setPadding(dpi(12f), 0, dpi(12f), 0)
                if (index == current) background = rounded(palette.alternate, palette.alternate, dp(10f), 0)
                isEnabled = available
                setOnClickListener {
                    popup?.dismiss()
                    if (index != current) { set(items, index, unavailable); chosen(index) }
                }
            })
        }
        val frame = FrameLayout(context).apply {
            background = rounded(palette.base, palette.cardBorder, dp(14f), dpi(1f))
            elevation = dp(8f)
            addView(ScrollView(context).apply { addView(list) })
        }
        val maxHeight = (resources.displayMetrics.heightPixels * 0.5f).toInt()
        frame.measure(MeasureSpec.makeMeasureSpec(width, MeasureSpec.EXACTLY), MeasureSpec.makeMeasureSpec(maxHeight, MeasureSpec.AT_MOST))
        popup = PopupWindow(frame, width, frame.measuredHeight, true).apply {
            elevation = dp(8f)
            isOutsideTouchable = true
            setOnDismissListener { popup = null; restyle(false) }
            showAsDropDown(this@ComboBox, 0, dpi(4f))
        }
        restyle(true)
    }
}
