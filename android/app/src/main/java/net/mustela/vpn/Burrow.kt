package net.mustela.vpn

import android.animation.ValueAnimator
import android.annotation.SuppressLint
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapShader
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.PointF
import android.graphics.Shader
import android.os.SystemClock
import android.view.View
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.PI
import kotlin.math.hypot
import kotlin.math.pow
import kotlin.math.sin

/**
 * The faint ferret burrows behind the whole app, and the pulses that run through them from the ferret. The desktop's
 * ui/src/burrow.rs draws the same, and describes the file they come from. [glow] is the pulses' color.
 */
@SuppressLint("ViewConstructor")
class Burrow(context: Context, private val theme: Theme, private val glow: () -> Int) : View(context) {
    private companion object {
        /** The page the burrows were drawn for, in dp, how far down it the ferret's den is, and the cells of their grid. */
        const val WIDE = 390f
        const val HIGH = 844f
        const val DEN = 292f
        const val CELL = 6f
        const val OVER = 48f
        const val STEP = 9f
        /** How fast a pulse runs, in dp per millisecond, how long it is, and how often one comes while connecting. */
        const val SPEED = 0.8f
        const val LENGTH = 700f
        const val EVERY = 1800L
    }

    private class Wave(val start: Long, val peak: Float)

    private val file = ByteBuffer.wrap(context.assets.open("burrow.bin").use { it.readBytes() }).order(ByteOrder.LITTLE_ENDIAN)
    private val columns = number()
    private val rows = number()
    private val near = Layer()
    private val deep = Layer()
    private val paint = Paint().apply { color = Color.WHITE; isFilterBitmap = true }
    private val waves = ArrayList<Wave>()
    private var gain = 0f
    private var drawn = 0L

    /** The middle of the ferret, and the size of the window, that the tunnels are sized for. */
    private var den = PointF()
    private var fitted = 0 to 0

    /** How far the burrows are pushed out to the left, how far the map's camera moved them, and how strongly the pulses show. */
    private var pushed = 0f
    private var drift = PointF()
    private var loud = 1f

    var phase = Phase.IDLE
        set(value) {
            if (field == value) return
            // Already connected when the app opened: nothing to celebrate.
            if (value == Phase.ONLINE && field == Phase.CONNECTING) waves += Wave(SystemClock.uptimeMillis(), 0.24f)
            field = value
            invalidate()
        }

    /** Moves the burrows, with the ferret's den at [den] on the first page. */
    fun place(den: PointF, pushed: Float, drift: PointF, loud: Float) {
        val size = width to height
        val fits = den == this.den && size == fitted
        if (fits && pushed == this.pushed && drift == this.drift) return
        if (!fits) {
            this.den = den; fitted = size
            for (layer in listOf(near, deep)) layer.fit()
        }
        this.pushed = pushed; this.drift = drift; this.loud = loud
        invalidate()
    }

    private fun number() = file.short.toInt() and 0xffff

    /** One layer of tunnels: the outlines' points, then the same points a pixel further out, where they fade away. */
    private inner class Layer {
        private val points: FloatArray
        private val ways: FloatArray
        private val indices: ShortArray
        private val far: ByteArray
        private val places: FloatArray
        private val cells: FloatArray
        private val colors: IntArray
        private val pixels = IntArray(columns * rows)
        private val light = Bitmap.createBitmap(columns, rows, Bitmap.Config.ARGB_8888)

        init {
            val points = ArrayList<Float>()
            val ways = ArrayList<Float>()
            val edges = ArrayList<Int>()
            repeat(number()) {
                val count = number()
                val first = points.size / 2
                val ring = FloatArray(count * 2) { file.short / 16f }
                for (index in 0 until count) {
                    val (next, last) = (index + 1) % count to (index + count - 1) % count
                    val x = ring[2 * next] - ring[2 * last]
                    val y = ring[2 * next + 1] - ring[2 * last + 1]
                    val length = hypot(x, y).coerceAtLeast(0.001f)
                    points += ring[2 * index]; points += ring[2 * index + 1]
                    ways += -y / length; ways += x / length
                    edges += first + index; edges += first + next
                }
            }
            val count = points.size / 2
            val inside = List(number() * 3) { number() }
            val rim = edges.chunked(2).flatMap { (a, b) -> listOf(a, a + count, b + count, a, b + count, b) }
            indices = (inside + rim).map(Int::toShort).toShortArray()
            this.points = points.toFloatArray()
            this.ways = ways.toFloatArray()
            far = ByteArray(columns * rows).also(file::get)
            places = FloatArray(count * 4)
            cells = FloatArray(count * 4) { at ->
                if (at % 2 == 0) points[at % (count * 2)] / CELL else (points[at % (count * 2)] + OVER) / CELL
            }
            colors = IntArray(count * 2)
        }

        /** Sizes the tunnels evenly, so that the den stays round, until they fill the window from the ferret out. */
        fun fit() {
            val scale = maxOf(width / WIDE, den.y / DEN, (height - den.y) / (HIGH - DEN))
            for (at in points.indices) {
                places[at] = if (at % 2 == 0) den.x + (points[at] - WIDE / 2) * scale else den.y + (points[at] - DEN) * scale
                places[points.size + at] = places[at] + ways[at]
            }
        }

        fun draw(canvas: Canvas, tunnel: Int, much: Float, shades: IntArray?) {
            canvas.save()
            canvas.translate(drift.x * much - pushed, drift.y * much + dp(1.5f))
            // The edge below catches a little light.
            fill(canvas, theme.lip)
            canvas.translate(0f, -dp(1.5f))
            fill(canvas, tunnel)
            if (shades != null) {
                for (at in pixels.indices) pixels[at] = shades[far[at].toInt() and 0xff]
                light.setPixels(pixels, 0, columns, 0, 0, columns, rows)
                paint.shader = BitmapShader(light, Shader.TileMode.CLAMP, Shader.TileMode.CLAMP)
                fill(canvas, Color.WHITE)
                paint.shader = null
            }
            canvas.restore()
        }

        private fun fill(canvas: Canvas, color: Int) {
            colors.fill(color, 0, colors.size / 2)
            colors.fill(color and 0xffffff, colors.size / 2, colors.size)
            canvas.drawVertices(Canvas.VertexMode.TRIANGLES, places.size, places, 0, cells, 0, colors, 0, indices, 0, indices.size, paint)
        }
    }

    override fun onDraw(canvas: Canvas) {
        val shades = shades()
        deep.draw(canvas, theme.deep, 0.1f, shades)
        near.draw(canvas, theme.near, 0.2f, shades)
    }

    /** The pulses' color at each distance now, or null between them. */
    private fun shades(): IntArray? {
        if (!ValueAnimator.areAnimatorsEnabled()) { waves.clear(); return null }
        val now = SystemClock.uptimeMillis()
        if (phase == Phase.CONNECTING && now - (waves.lastOrNull()?.start ?: 0) > EVERY) waves += Wave(now, 0.11f)
        waves.removeAll { (now - it.start) * SPEED > 254 * STEP + LENGTH }
        if (waves.isEmpty()) return null
        postInvalidateOnAnimation()
        val target = if (phase == Phase.IDLE) 0f else loud
        gain += (target - gain) * (1 - 0.92f.pow((now - drawn).coerceAtMost(100) * 0.06f))
        drawn = now
        val color = glow()
        return IntArray(256) { far ->
            var bright = 0f
            for (wave in waves) {
                val u = ((now - wave.start) * SPEED - far * STEP) / LENGTH
                if (u in 0f..1f) bright += wave.peak * sin(PI.toFloat() * u.pow(0.7f)).pow(2)
            }
            if (far == 255) 0 else Theme.fade(color, (bright * gain).coerceAtMost(0.7f))
        }
    }
}
