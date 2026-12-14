package com.firejisan.capture

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.SweepGradient
import android.util.AttributeSet
import android.view.View
import android.view.animation.LinearInterpolator
import kotlin.math.min

/**
 * Hardware-friendly rotating red neon border glow for all 4 corners (or circular bubble).
 * Never intercepts touch events.
 */
class NeonBorderGlowView @JvmOverloads constructor(
    context: Context,
    attrs: AttributeSet? = null,
    defStyleAttr: Int = 0
) : View(context, attrs, defStyleAttr) {

    var isCircular: Boolean = false
        set(value) {
            field = value
            invalidate()
        }

    var cornerRadiusDp: Float = 14f
        set(value) {
            field = value
            invalidate()
        }

    private var sweepAngle = 0f
    private var pulseFactor = 1f
    private val rect = RectF()
    private val gradMatrix = Matrix()
    private var sweepGradient: SweepGradient? = null

    private val outerGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
    }
    private val midGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
    }
    private val corePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
    }

    private var rotateAnimator: ValueAnimator? = null
    private var pulseAnimator: ValueAnimator? = null

    init {
        isClickable = false
        isFocusable = false
    }

    override fun onSizeChanged(w: Int, h: Int, oldw: Int, oldh: Int) {
        super.onSizeChanged(w, h, oldw, oldh)
        if (w <= 0 || h <= 0) return

        val colors = intArrayOf(
            Color.argb(30, 183, 28, 28),
            Color.argb(180, 229, 57, 53),
            Color.argb(255, 255, 23, 68),
            Color.argb(255, 255, 138, 128),
            Color.argb(255, 255, 23, 68),
            Color.argb(110, 183, 28, 28),
            Color.argb(24, 183, 28, 28),
            Color.argb(160, 229, 57, 53),
            Color.argb(255, 255, 23, 68),
            Color.argb(30, 183, 28, 28)
        )
        val positions = floatArrayOf(
            0.0f, 0.12f, 0.22f, 0.25f, 0.28f,
            0.42f, 0.56f, 0.72f, 0.85f, 1.0f
        )
        sweepGradient = SweepGradient(w / 2f, h / 2f, colors, positions)
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        startAnimations()
    }

    override fun onDetachedFromWindow() {
        stopAnimations()
        super.onDetachedFromWindow()
    }

    override fun onVisibilityChanged(changedView: View, visibility: Int) {
        super.onVisibilityChanged(changedView, visibility)
        if (visibility == VISIBLE && isAttachedToWindow) {
            startAnimations()
        } else if (visibility != VISIBLE) {
            stopAnimations()
        }
    }

    private fun startAnimations() {
        if (rotateAnimator?.isRunning != true) {
            rotateAnimator = ValueAnimator.ofFloat(0f, 360f).apply {
                duration = 2600L
                repeatCount = ValueAnimator.INFINITE
                interpolator = LinearInterpolator()
                addUpdateListener { anim ->
                    sweepAngle = anim.animatedValue as Float
                    invalidate()
                }
                start()
            }
        }
        if (pulseAnimator?.isRunning != true) {
            pulseAnimator = ValueAnimator.ofFloat(0.75f, 1.0f).apply {
                duration = 1400L
                repeatMode = ValueAnimator.REVERSE
                repeatCount = ValueAnimator.INFINITE
                addUpdateListener { anim ->
                    pulseFactor = anim.animatedValue as Float
                }
                start()
            }
        }
    }

    private fun stopAnimations() {
        rotateAnimator?.cancel()
        rotateAnimator = null
        pulseAnimator?.cancel()
        pulseAnimator = null
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val w = width.toFloat()
        val h = height.toFloat()
        if (w <= 2f || h <= 2f) return

        val grad = sweepGradient ?: return
        gradMatrix.reset()
        gradMatrix.setRotate(sweepAngle, w / 2f, h / 2f)
        grad.setLocalMatrix(gradMatrix)

        val d = resources.displayMetrics.density
        val pad = 2.5f * d
        rect.set(pad, pad, w - pad, h - pad)

        outerGlowPaint.shader = grad
        outerGlowPaint.strokeWidth = 7f * d
        outerGlowPaint.alpha = (95 * pulseFactor).toInt().coerceIn(40, 140)

        midGlowPaint.shader = grad
        midGlowPaint.strokeWidth = 3.5f * d
        midGlowPaint.alpha = (185 * pulseFactor).toInt().coerceIn(110, 230)

        corePaint.shader = grad
        corePaint.strokeWidth = 1.6f * d
        corePaint.alpha = 255

        if (isCircular) {
            val radius = (min(w, h) / 2f) - pad
            canvas.drawCircle(w / 2f, h / 2f, radius, outerGlowPaint)
            canvas.drawCircle(w / 2f, h / 2f, radius, midGlowPaint)
            canvas.drawCircle(w / 2f, h / 2f, radius, corePaint)
        } else {
            val r = cornerRadiusDp * d
            canvas.drawRoundRect(rect, r, r, outerGlowPaint)
            canvas.drawRoundRect(rect, r, r, midGlowPaint)
            canvas.drawRoundRect(rect, r, r, corePaint)
        }
    }
}
