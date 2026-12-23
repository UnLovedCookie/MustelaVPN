package net.mustela.vpn

import android.annotation.SuppressLint
import android.content.Context
import android.view.MotionEvent
import android.view.View
import android.view.ViewConfiguration
import android.view.animation.PathInterpolator
import android.widget.ScrollView
import kotlin.math.abs

/** A list that a finger can pull past its ends, also when it all fits. It springs back when let go. */
@SuppressLint("ViewConstructor")
class BounceScroll(context: Context, private val list: View) : ScrollView(context) {
    private companion object {
        val SPRING = PathInterpolator(0.3f, 1.4f, 0.5f, 1f)
        const val SPRING_MILLIS = 500L
    }

    private val slop = ViewConfiguration.get(context).scaledTouchSlop
    private var downY = 0f
    private var lastY = 0f
    private var moved = false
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
            MotionEvent.ACTION_DOWN -> { downY = event.y; lastY = event.y; moved = false; pulling = false }
            MotionEvent.ACTION_MOVE -> {
                val step = event.y - lastY
                lastY = event.y
                if (abs(event.y - downY) > slop) moved = true
                if (moved && !pulling && step != 0f && !canScrollVertically(if (step > 0) -1 else 1)) begin(event)
                if (pulling) { pull(step); return true }
            }
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL -> if (pulling) {
                pulling = false
                list.animate().translationY(0f).setDuration(SPRING_MILLIS).setInterpolator(SPRING)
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
    }
}
