package net.mustela.vpn

import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.animation.PathInterpolator
import android.widget.ScrollView
import kotlin.math.abs

/** A list that a finger can pull past its ends, also when it all fits. It springs back when let go. */
@SuppressLint("ViewConstructor")
class BounceScroll(context: Context, private val list: View, private val moved: () -> Unit) : ScrollView(context) {
    private companion object {
        val SPRING = PathInterpolator(0.3f, 1.4f, 0.5f, 1f)
        const val SPRING_MILLIS = 500L
    }

    private val slop = ViewConfiguration.get(context).scaledTouchSlop
    private var downY = 0f
    private var lastY = 0f
    private var dragged = false
    /** Whether this touch pulled the list past an end, and how far it still is: positive at the top. */
    private var pulling = false
    private var pulled = 0f

    init {
        isVerticalScrollBarEnabled = false
        overScrollMode = OVER_SCROLL_NEVER
        clipToPadding = false
        addView(list)
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> { downY = event.y; lastY = event.y; dragged = false; pulling = false }
            MotionEvent.ACTION_MOVE -> {
                val step = event.y - lastY
                lastY = event.y
                if (abs(event.y - downY) > slop) dragged = true
                if (dragged && !pulling && step != 0f && !canScrollVertically(if (step > 0) -1 else 1)) begin(event)
                if (pulling) { pull(step); return true }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> if (pulling) {
                pulling = false
                list.animate().translationY(0f).setDuration(SPRING_MILLIS).setInterpolator(SPRING).setUpdateListener { moved() }
                return true
            }
        }
        return pulling || super.dispatchTouchEvent(event)
    }

    /** Takes the touch from the rows, so that none is chosen, and holds the list where it is. */
    private fun begin(event: MotionEvent) {
        pulling = true
        MotionEvent.obtain(event).apply { action = MotionEvent.ACTION_CANCEL; super.dispatchTouchEvent(this); recycle() }
        list.animate().cancel()
        val shift = list.translationY
        pulled = dp(200f) * shift / (dp(110f) - abs(shift))
    }

    /** Moves the list by less the further it is pulled, never past 110 dp. Back at the end, it scrolls again. */
    private fun pull(step: Float) {
        if (pulled == 0f && canScrollVertically(if (step > 0) -1 else 1)) { scrollBy(0, -step.toInt()); return }
        val to = pulled + step
        pulled = if (pulled * to < 0) 0f else to
        list.translationY = dp(110f) * pulled / (abs(pulled) + dp(200f))
        moved()
    }

    override fun onScrollChanged(left: Int, top: Int, oldLeft: Int, oldTop: Int) { super.onScrollChanged(left, top, oldLeft, oldTop); moved() }

    /** How far the list can scroll. */
    val length get() = (list.height + paddingTop + paddingBottom - height).coerceAtLeast(0)
    /** How far it is stretched past its top (negative) or its bottom. */
    val stretch get() = -list.translationY
}

/** The bar beside a list that shows where it is, and drags it. Where the list fits, it only shows while that is stretched. */
@SuppressLint("ViewConstructor")
class ScrollBar(context: Context, private val theme: Theme, private val list: () -> BounceScroll) : View(context) {
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val shown = Tween(0f, 300) { invalidate() }
    private val lit = Tween(0f, 200) { invalidate() }
    private var lastY = 0f
    /** Where the drag has the list, as whole pixels would lose slow drags. */
    private var at = 0f

    fun update() {
        val list = list()
        shown.to(if (list.length > 0 || list.stretch != 0f) 1f else 0f)
        invalidate()
    }

    /** The bar's top and height. A stretched list pushes it together against that end. */
    private fun bar(): Pair<Float, Float> {
        val list = list()
        val track = (height - list.paddingTop - list.paddingBottom).toFloat()
        val size = track * height / (height + list.length + 4 * abs(list.stretch))
        val part = if (list.length > 0) list.scrollY.toFloat() / list.length else if (list.stretch > 0) 1f else 0f
        return list.paddingTop + (track - size) * part to size
    }

    override fun onDraw(canvas: Canvas) {
        val (top, size) = bar()
        paint.color = Theme.fade(theme.muted, (0.35f + 0.45f * lit.value) * shown.value)
        canvas.drawRoundRect(width - dp(10f), top, width - dp(6f), top + size, dp(2f), dp(2f), paint)
    }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean {
        val list = list()
        val (top, size) = bar()
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                if (list.length == 0 || event.y !in top - dp(12f)..top + size + dp(12f)) return false
                lastY = event.y; at = list.scrollY.toFloat()
                lit.to(1f)
            }
            MotionEvent.ACTION_MOVE -> {
                val room = height - list.paddingTop - list.paddingBottom - size
                at = (at + (event.y - lastY) * list.length / room).coerceIn(0f, list.length.toFloat())
                lastY = event.y
                list.scrollTo(0, at.toInt())
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> lit.to(0f)
        }
        return true
    }
}
