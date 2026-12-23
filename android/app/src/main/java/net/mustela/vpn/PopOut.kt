package net.mustela.vpn

import android.annotation.SuppressLint
import android.app.Dialog
import android.graphics.Canvas
import android.graphics.Outline
import android.graphics.Path
import android.graphics.RectF
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.ViewOutlineProvider
import android.view.WindowManager.LayoutParams
import android.view.animation.AccelerateDecelerateInterpolator
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView

/**
 * A menu that pops out of [row]: the current one of [labels] lies exactly over the row's value, and the box opens up
 * and down from there. Closing folds it back onto the choice. Those in [unavailable] are shown but cannot be picked.
 */
internal class PopOut(
    private val row: View, theme: Theme, labels: List<String>, private var current: Int, unavailable: Set<Int>, chosen: (Int) -> Unit,
) : Dialog(row.context, R.style.PopOut) {
    private val list = ChoiceList(context, theme)
    private val scroll = ScrollView(context).apply { isVerticalScrollBarEnabled = false; addView(list) }
    private val box = Box(theme)
    private val shown = Tween(0f, 250, ::place)
    private var closing = false
    /** The middle of the row's value, and the top of the open box. */
    private var middle = 0f
    private var top = 0f

    init {
        labels.forEachIndexed { index, text ->
            list.addView(ChoiceRow(context, theme, 48f).apply {
                clipChildren = false
                addView(label(context, text, 16f, theme.text, Theme.SEMIBOLD).apply { gravity = Gravity.END; maxLines = 1 },
                    LinearLayout.LayoutParams(0, WRAP_CONTENT, 1f).apply { marginEnd = dpi(8f) })
                addView(check, LinearLayout.LayoutParams(dpi(16f), dpi(16f)))
                isEnabled = index !in unavailable
                setOnClickListener {
                    if (closing) return@setOnClickListener
                    val changed = index != current
                    current = index
                    list.choose(index)
                    cancel()
                    if (changed) chosen(index)
                }
            })
        }
        list.choose(current)
        box.addView(scroll)
        val root = FrameLayout(context)
        root.setOnClickListener { cancel() }
        root.addView(box, FrameLayout.LayoutParams(MATCH_PARENT, WRAP_CONTENT).apply { marginStart = root.dpi(150f); marginEnd = root.dpi(16f) })
        setContentView(root)
        window!!.setLayout(MATCH_PARENT, MATCH_PARENT)
        show()
        root.post { open(root) }
    }

    /** Folds the menu before it goes, also for Back and a tap beside it. */
    override fun cancel() {
        if (closing) return
        closing = true
        // Touches go to the app right away.
        window!!.addFlags(LayoutParams.FLAG_NOT_TOUCHABLE or LayoutParams.FLAG_NOT_FOCUSABLE)
        if (shown.value == 0f) dismiss() else shown.to(0f)
    }

    private fun open(root: View) {
        val (rowAt, rootAt) = listOf(row, root).map { view -> IntArray(2).also(view::getLocationOnScreen)[1] }
        middle = rowAt - rootAt + row.height / 2f
        scroll.scrollTo(0, entry().run { (top + bottom - scroll.height) / 2 })
        top = inLine().coerceAtMost(root.height - box.height - box.dp(4f)).coerceAtLeast(box.dp(4f))
        if (!closing) shown.to(1f)
    }

    private fun entry() = list.getChildAt(current)

    /** Where the entry is inside the box. */
    private fun entryTop() = box.paddingTop + entry().top - scroll.scrollY.toFloat()

    /** The box's top with the entry over the row's value. */
    private fun inLine() = middle - entryTop() - entry().height / 2f

    private fun place(shown: Float) {
        fun mix(from: Float, to: Float) = from + (to - from) * shown
        box.translationY = mix(inLine(), top)
        box.alpha = 1f
        box.elevation = box.dp(8f) * (shown * 5 - 4).coerceAtLeast(0f)
        val inset = box.dp(INSET)
        box.reveal(RectF(mix(inset, 0f), mix(entryTop(), 0f), mix(box.width - inset, box.width.toFloat()),
            mix(entryTop() + entry().height, box.height.toFloat())), mix(box.dp(INNER), box.dp(OUTER)))
        // Folded onto the choice, it fades into the row.
        if (closing && shown == 0f) box.animate().alpha(0f).setDuration(200).setInterpolator(AccelerateDecelerateInterpolator())
            .withEndAction { if (box.isAttachedToWindow) dismiss() }
    }

    /** The menu's box, of which only a part shows while it opens and closes. */
    @SuppressLint("ViewConstructor")
    private inner class Box(theme: Theme) : FrameLayout(context) {
        private val face = RectF()
        private var radius = 0f
        private val shape = Path()

        init {
            alpha = 0f
            isClickable = true
            setPadding(dpi(INSET), dpi(INSET), dpi(INSET), dpi(INSET))
            background = Fill(0f) { theme.menu }
            outlineProvider = object : ViewOutlineProvider() {
                override fun getOutline(view: View, outline: Outline) =
                    outline.setRoundRect(face.left.toInt(), face.top.toInt(), face.right.toInt(), face.bottom.toInt(), radius)
            }
        }

        fun reveal(face: RectF, radius: Float) {
            this.face.set(face)
            this.radius = radius
            shape.rewind()
            shape.addRoundRect(face, radius, radius, Path.Direction.CW)
            invalidateOutline()
            invalidate()
        }

        override fun draw(canvas: Canvas) {
            canvas.save()
            canvas.clipPath(shape)
            super.draw(canvas)
            canvas.restore()
        }
    }
}
