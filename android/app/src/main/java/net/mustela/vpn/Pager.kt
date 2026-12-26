package net.mustela.vpn

import android.annotation.SuppressLint
import android.content.Context
import android.view.MotionEvent
import android.view.VelocityTracker
import android.view.View
import android.view.ViewConfiguration
import android.widget.FrameLayout
import kotlin.math.abs
import kotlin.math.roundToInt

/** Pages side by side. A swipe drags them, and [moved] reports where they are: 1.5 is halfway from the second to the third. */
@SuppressLint("ViewConstructor")
class Pager(context: Context, private val moved: (Float) -> Unit, private val turned: (Int) -> Unit) : FrameLayout(context) {
    companion object {
        /** How long pages take to settle, in milliseconds. */
        const val SETTLE = 320L
        /** How long they take to catch up with a finger on the tabs. */
        const val CATCH_UP = 120L
    }

    private var page = 0
    private val position = Tween(0f, SETTLE, ::place)
    private val slop = ViewConfiguration.get(context).scaledTouchSlop
    private var velocity: VelocityTracker? = null
    private var downX = 0f
    private var downY = 0f
    private var dragging = false
    /** Where the pages and the finger were when the drag began. */
    private var heldPosition = 0f
    private var heldX = 0f

    /** Where a finger on the tabs holds the pages, and how far they still are from it. */
    private var held: Float? = null
    private val behind = Tween(0f, CATCH_UP) { behind -> held?.let { position.snap(it + behind) } }

    /** Keeps the pages at [to] while a finger drags the tabs. */
    fun hold(to: Float) {
        val gap = position.value - to
        val began = held == null
        held = to
        if (began) { behind.snap(gap); behind.to(0f) } else position.snap(to + behind.value)
    }

    /** Lets go of the pages, which settle on the nearest one. */
    fun release() { held?.let { held = null; turn(it.roundToInt()) } }

    fun turn(to: Int, animate: Boolean = true) {
        page = to
        if (animate) position.to(to.toFloat()) else position.snap(to.toFloat())
        turned(to)
    }

    private fun place(position: Float) {
        for (index in 0 until childCount) getChildAt(index).apply {
            translationX = (index - position) * this@Pager.width
            visibility = if (abs(index - position) < 1f) View.VISIBLE else View.INVISIBLE
        }
        moved(position)
    }

    override fun onLayout(changed: Boolean, left: Int, top: Int, right: Int, bottom: Int) {
        super.onLayout(changed, left, top, right, bottom)
        place(position.value)
    }

    override fun onInterceptTouchEvent(event: MotionEvent): Boolean { follow(event); return dragging }

    @SuppressLint("ClickableViewAccessibility")
    override fun onTouchEvent(event: MotionEvent): Boolean { follow(event); return true }

    private fun follow(event: MotionEvent) {
        if (event.actionMasked == MotionEvent.ACTION_DOWN) {
            velocity?.recycle()
            velocity = VelocityTracker.obtain()
            downX = event.x; downY = event.y; dragging = false
        }
        velocity?.addMovement(event)
        when (event.actionMasked) {
            // The last stretch of a quick swipe can come with the finger's release.
            MotionEvent.ACTION_MOVE, MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> {
                val across = abs(event.x - downX)
                if (!dragging && event.actionMasked == MotionEvent.ACTION_MOVE && across > slop && across > abs(event.y - downY)) {
                    dragging = true
                    // From where the finger went down: a busy phone can report most of a swipe as its first move.
                    heldPosition = position.value; heldX = downX + if (event.x > downX) slop else -slop
                    parent.requestDisallowInterceptTouchEvent(true)
                }
                if (dragging) {
                    val to = heldPosition - (event.x - heldX) / width
                    val inside = to.coerceIn(0f, childCount - 1f)
                    // Past the first and last page they only give a little.
                    position.snap(inside + (to - inside) / 4)
                    if (event.actionMasked != MotionEvent.ACTION_MOVE) { dragging = false; settle(event) }
                }
            }
        }
    }

    /** Turns the page after a fifth of the width or a quick swipe, or lets it go back. */
    private fun settle(event: MotionEvent) {
        val speed = velocity?.run { computeCurrentVelocity(1000); xVelocity } ?: 0f
        val dragged = position.value - page
        val quick = abs(speed) > dp(500f)
        val step = when {
            event.actionMasked == MotionEvent.ACTION_CANCEL -> 0
            quick -> if (speed < 0) 1 else -1
            abs(dragged) > 0.2f -> if (dragged > 0) 1 else -1
            else -> 0
        }
        turn((page + step).coerceIn(0, childCount - 1))
    }
}
