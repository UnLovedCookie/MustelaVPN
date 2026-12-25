package net.mustela.vpn

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Canvas
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.PointF
import android.graphics.Shader
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import org.json.JSONObject

/** The Region screen (ui/src/app/map.rs on the desktop): a dotted map over the whole screen, with the regions down its right side. */
@SuppressLint("ViewConstructor")
class RegionScreen(context: Context, private val theme: Theme, private val flags: Flags, map: JSONObject, back: () -> Unit,
                   private val chosen: (Int) -> Unit, moved: () -> Unit) : FrameLayout(context) {
    companion object {
        /** How much wider than the window it is, on its left, in dp. That part is only seen while it slides in. */
        const val LEAD = 260f
    }

    private val map = MapView(context, theme, map, moved)
    private val list = ChoiceList(context, theme)
    private val bar: ScrollBar = ScrollBar(context, theme) { scroll }
    private val scroll: BounceScroll = BounceScroll(context, list) { bar.update() }
    /** How far the map's camera is from where it is with no region chosen, on the map's own scale. */
    val drift get() = map.drift()
    private val back = FrameLayout(context).apply {
        background = Fill(dp(INNER)) { pressed -> if (pressed) theme.menu else theme.surface }
        contentDescription = context.getString(R.string.back)
        isFocusable = true
        setOnClickListener { back() }
        addView(IconView(context, Icon.BACK, 24f) { theme.text }, LayoutParams(MATCH_PARENT, MATCH_PARENT))
    }
    private var names = emptyList<String>()

    init {
        // Nothing behind the map takes its touches.
        isClickable = true
        clipChildren = false
        addView(this.map, LayoutParams(MATCH_PARENT, MATCH_PARENT))
        addView(scroll, LayoutParams(dpi(212f), MATCH_PARENT, Gravity.END).apply { marginEnd = dpi(16f) })
        addView(bar, LayoutParams(dpi(16f), MATCH_PARENT, Gravity.END))
        addView(this.back, LayoutParams(dpi(48f), dpi(48f)).apply { marginStart = dpi(16f) })
    }

    /** Keeps the list and the back button clear of the system bars. */
    fun inset(top: Int, bottom: Int) {
        scroll.setPadding(0, top + dpi(8f), 0, bottom + dpi(8f))
        (back.layoutParams as LayoutParams).topMargin = top + dpi(12f)
        requestLayout()
    }

    /** The rows share the height from top to bottom, and scroll where there are too many. */
    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val room = MeasureSpec.getSize(heightMeasureSpec) - scroll.paddingTop - scroll.paddingBottom
        val share = (room / list.childCount.coerceAtLeast(1)).coerceIn(dpi(56f), dpi(84f))
        for (index in 0 until list.childCount) list.getChildAt(index).minimumHeight = share
        super.onMeasure(widthMeasureSpec, heightMeasureSpec)
    }

    override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
        super.onLayout(changed, left, top, right, bottom)
        bar.update()
    }

    /** Lists [names], each before the flag of its [countries], with the one at [current] chosen. [spot] is where that region is on the map, when it is a place. */
    fun show(names: List<String>, countries: List<String>, current: Int, spot: PointF?) {
        if (names != this.names) {
            this.names = names
            list.removeAllViews()
            names.forEachIndexed { index, name -> list.addView(row(index, name, countries[index])) }
        }
        list.choose(current)
        map.look(spot)
    }

    /** Scrolls to the chosen region. */
    fun reveal(current: Int) = scroll.post {
        list.getChildAt(current)?.let { scroll.scrollTo(0, (it.top + it.bottom - scroll.height) / 2) }
    }

    private fun row(index: Int, name: String, country: String) = ChoiceRow(context, theme, 56f).apply {
        addView(check)
        addView(label(context, name, 17f, theme.text, Theme.SEMIBOLD).apply {
            gravity = Gravity.END; maxLines = 2
        }, LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginEnd = dpi(10f) })
        // The flags line up at the right, with a globe for Automatic.
        addView(if (index == 0) IconView(context, Icon.GLOBE, 20f) { theme.text } else ImageView(context).apply { setImageDrawable(flags.of(country)) },
            LinearLayout.LayoutParams(dpi(20f), dpi(20f)))
        setOnClickListener { chosen(index) }
    }
}

/** The world in dots, over a veil that dims the burrows. It fades in over the lead-in, and out under the list. It flies to the chosen region and marks it. */
@SuppressLint("ViewConstructor")
private class MapView(context: Context, private val theme: Theme, map: JSONObject, private val moved: () -> Unit) : View(context) {
    private val size = PointF(map.getDouble("width").toFloat(), map.getDouble("height").toFloat())
    private val radius = map.getDouble("dot").toFloat()
    private val dots = map.getJSONArray("dots").let { list -> FloatArray(list.length()) { list.getDouble(it).toFloat() } }
    private val points = FloatArray(dots.size)
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { strokeCap = Paint.Cap.ROUND }
    private var spot: PointF? = null

    /** The map's zoom and offset: where it was, where it goes, and how far it has got. */
    private var from = floatArrayOf(1f, 0f, 0f)
    private var to = from
    private val flight = Tween(1f, 900) { invalidate(); moved() }
    private val mark = Tween(1f, 300) { invalidate() }

    fun look(spot: PointF?) {
        if (spot == this.spot && to !== from) return
        this.spot = spot
        mark.snap(0f); mark.to(1f)
        fly()
    }

    override fun onSizeChanged(width: Int, height: Int, oldWidth: Int, oldHeight: Int) { fly(); flight.snap(1f) }

    private fun fly() {
        if (height == 0) return
        from = view()
        to = view(spot)
        flight.snap(0f); flight.to(1f)
    }

    /** The view of a region's [spot], or of the whole map. */
    private fun view(spot: PointF?): FloatArray {
        val zoom = height / size.y * if (spot != null) 1.4f else 1.03f
        val look = spot ?: PointF(size.x / 2, 150f)
        return floatArrayOf(zoom, width * 0.27f - look.x * zoom, (height / 2f - look.y * zoom).coerceIn(height - size.y * zoom, 0f))
    }

    fun drift(): PointF {
        if (height == 0) return PointF()
        val (now, start) = view() to view(null)
        return PointF((now[1] - start[1]) * size.y / height, (now[2] - start[2]) * size.y / height)
    }

    private fun view() = FloatArray(3) { from[it] + (to[it] - from[it]) * flight.value }

    override fun onDraw(canvas: Canvas) {
        val (zoom, left, top) = view()
        for (at in dots.indices step 2) {
            points[at] = left + dots[at] * zoom
            points[at + 1] = top + dots[at + 1] * zoom
        }
        val lead = dp(RegionScreen.LEAD)
        paint.shader = LinearGradient(-lead, 0f, 0f, 0f, Theme.fade(theme.ground, 0f), Theme.fade(theme.ground, 0.76f), Shader.TileMode.CLAMP)
        canvas.drawRect(-lead, 0f, width.toFloat(), height.toFloat(), paint)
        // Solid on the left third, gone behind the list's right edge.
        val (clear, end) = Theme.fade(theme.dots, 0f) to width * 0.85f
        paint.shader = LinearGradient(-lead, 0f, end, 0f, intArrayOf(clear, theme.dots, theme.dots, clear),
            floatArrayOf(0f, lead / (lead + end), (lead + width * 0.35f) / (lead + end), 1f), Shader.TileMode.CLAMP)
        paint.color = theme.dots
        paint.strokeWidth = radius * zoom * 2
        canvas.drawPoints(points, paint)
        paint.shader = null
        spot?.let {
            val x = left + it.x * zoom
            val y = top + it.y * zoom
            paint.color = Theme.fade(theme.accentText, 0.25f)
            canvas.drawCircle(x, y, dp(21f) * mark.value, paint)
            paint.color = theme.accentText
            canvas.drawCircle(x, y, dp(7f) * mark.value, paint)
        }
    }
}
