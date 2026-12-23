package io.eivro.client

import android.animation.ValueAnimator
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.animation.DecelerateInterpolator
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.min
import kotlin.math.roundToInt

internal const val MATCH = ViewGroup.LayoutParams.MATCH_PARENT
internal const val WRAP = ViewGroup.LayoutParams.WRAP_CONTENT

internal fun Context.dp(n: Int) = (n * resources.displayMetrics.density).roundToInt()

internal fun View.pad(horizontal: Int, vertical: Int) =
    setPadding(
        context.dp(horizontal),
        context.dp(vertical),
        context.dp(horizontal),
        context.dp(vertical),
    )

internal fun ViewGroup.column(): LinearLayout =
    LinearLayout(context).apply {
        orientation = LinearLayout.VERTICAL
        this@column.addView(this, MATCH, WRAP)
    }

internal fun Context.row() =
    LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
    }

internal fun LinearLayout.gap(value: Int) = addView(View(context), MATCH, context.dp(value))

internal fun LinearLayout.flex(child: View, weight: Float = 1f) =
    addView(child, LinearLayout.LayoutParams(0, WRAP, weight))

internal fun LinearLayout.space(weight: Float) =
    addView(View(context), LinearLayout.LayoutParams(MATCH, 0, weight))

internal class Design(val context: Context, val dark: Boolean) {
    private fun tone(day: String, night: String) = Color.parseColor(if (dark) night else day)

    val bg = tone("#F5F8F6", "#121B19")
    val panel = tone("#FFFFFF", "#1D2926")
    val raised = tone("#E5EEE9", "#263632")
    val line = tone("#D5E0DB", "#31433E")
    val text = tone("#162821", "#F2F7F5")
    val dim = tone("#50625C", "#ADBFBA")
    val accent = tone("#21664E", "#A9DCC4")
    val onAccent = tone("#FFFFFF", "#0B2B20")
    val caution = tone("#933D25", "#FFBBA4")
    val regular: Typeface = Typeface.createFromAsset(context.assets, "Inter-Regular.ttf")
    val bold: Typeface = Typeface.createFromAsset(context.assets, "Inter-SemiBold.ttf")

    fun surface(color: Int = panel, radius: Int = 18, border: Boolean = false) =
        GradientDrawable().apply {
            setColor(color)
            cornerRadius = context.dp(radius).toFloat()
            if (border) setStroke(context.dp(1), line)
        }

    fun touch(color: Int, radius: Int = 14, border: Boolean = false): RippleDrawable {
        val highlight = ColorStateList.valueOf(if (dark) 0x27FFFFFF else 0x19002D20)
        return RippleDrawable(
            highlight,
            surface(color, radius, border),
            surface(Color.WHITE, radius),
        )
    }

    fun label(value: String, size: Int = 15, color: Int = text, strong: Boolean = false) =
        TextView(context).apply {
            text = value
            textSize = size.toFloat()
            setTextColor(color)
            typeface = if (strong) bold else regular
            includeFontPadding = false
            setLineSpacing(context.dp(2).toFloat(), 1f)
        }

    fun action(value: String, primary: Boolean = true, onClick: () -> Unit) =
        Button(context).apply {
            text = value
            textSize = 16f
            isAllCaps = false
            typeface = bold
            minWidth = 0
            minimumWidth = 0
            minimumHeight = context.dp(54)
            setTextColor(if (primary) onAccent else accent)
            background = touch(if (primary) accent else raised, 16)
            stateListAnimator = null
            pad(15, 13)
            setOnClickListener { onClick() }
        }

    fun field(hintText: String, multiline: Boolean = false) =
        EditText(context).apply {
            hint = hintText
            typeface = regular
            textSize = 15f
            setTextColor(this@Design.text)
            setHintTextColor(dim)
            setSingleLine(!multiline)
            gravity = Gravity.START or Gravity.CENTER_VERTICAL
            minimumHeight = context.dp(52)
            if (multiline) {
                minLines = 3
                maxLines = 8
                gravity = Gravity.START or Gravity.TOP
            }
            background = surface(panel, 15, true)
            pad(15, 13)
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }

    fun icon(name: String, color: Int = dim) =
        Symbol(context, name, color).apply {
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
        }

    fun control(name: String, hint: String, onClick: () -> Unit) =
        icon(name, text).apply {
            background = touch(Color.TRANSPARENT, 24)
            contentDescription = hint
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            isFocusable = true
            setOnClickListener { onClick() }
        }

    fun item(
        title: String,
        detail: String = "",
        symbol: String = "forward",
        active: Boolean = false,
        compactLabels: Boolean = false,
        onClick: (() -> Unit)? = null,
    ) =
        context.row().apply {
            minimumHeight = context.dp(60)
            background =
                if (onClick == null) surface() else touch(if (active) raised else panel, 16)
            pad(17, 15)
            val labels =
                LinearLayout(context).apply {
                    orientation = LinearLayout.VERTICAL
                    addView(
                        label(title, 16, if (active) accent else text, true).apply {
                            if (compactLabels) {
                                maxLines = 2
                                ellipsize = android.text.TextUtils.TruncateAt.END
                            }
                        },
                    )
                    if (detail.isNotEmpty()) {
                        gap(5)
                        addView(
                            label(detail, 13, dim).apply {
                                if (compactLabels) {
                                    maxLines = 1
                                    ellipsize = android.text.TextUtils.TruncateAt.END
                                }
                            },
                        )
                    }
                }
            flex(labels)
            if (symbol.isNotEmpty())
                addView(icon(symbol, if (active) accent else dim), context.dp(28), context.dp(28))
            if (onClick != null) {
                isFocusable = true
                setOnClickListener { onClick() }
            }
        }
}

// These views are constructed in Kotlin, never inflated from XML.
@android.annotation.SuppressLint("ViewConstructor")
internal class Symbol(context: Context, private val name: String, private val ink: Int) :
    View(context) {
    private val symbolPath = Path()
    private val stroke =
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeCap = Paint.Cap.ROUND
            strokeJoin = Paint.Join.ROUND
            strokeWidth = 1.8f
            color = ink
        }

    override fun onDraw(canvas: Canvas) {
        val size = min(context.dp(24), min(width, height)).toFloat()
        canvas.translate((width - size) / 2, (height - size) / 2)
        canvas.scale(size / 24f, size / 24f)
        fun path(vararg coordinates: Int) {
            val p = symbolPath
            p.rewind()
            p.moveTo(coordinates[0].toFloat(), coordinates[1].toFloat())
            for (i in 2 until coordinates.size step 2) p.lineTo(
                coordinates[i].toFloat(),
                coordinates[i + 1].toFloat(),
            )
            canvas.drawPath(p, stroke)
        }
        fun circle(x: Float, y: Float, r: Float) = canvas.drawCircle(x, y, r, stroke)
        when (name) {
            "logo" -> {
                stroke.strokeWidth = 2.6f
                path(20, 4, 4, 4, 4, 20, 20, 20)
                path(4, 12, 16, 12)
            }
            "back" -> path(15, 5, 8, 12, 15, 19)
            "forward" -> path(9, 6, 15, 12, 9, 18)
            "down" -> path(6, 9, 12, 15, 18, 9)
            "check" -> path(4, 12, 10, 18, 20, 6)
            "add" -> {
                path(12, 4, 12, 20)
                path(4, 12, 20, 12)
            }
            "more" -> {
                stroke.style = Paint.Style.FILL
                circle(5f, 12f, 1.8f)
                circle(12f, 12f, 1.8f)
                circle(19f, 12f, 1.8f)
            }
            "close" -> {
                path(5, 5, 19, 19)
                path(19, 5, 5, 19)
            }
            "help" -> {
                circle(12f, 12f, 9.5f)
                symbolPath.rewind()
                symbolPath.moveTo(9f, 9f)
                symbolPath.cubicTo(9f, 5f, 15f, 5f, 15f, 9f)
                symbolPath.cubicTo(15f, 11.5f, 12f, 11f, 12f, 13.5f)
                canvas.drawPath(symbolPath, stroke)
                canvas.drawPoint(12f, 17f, stroke)
            }
            "home" -> {
                canvas.drawArc(3f, 3f, 21f, 21f, -55f, 290f, false, stroke)
                path(12, 2, 12, 11)
            }
            "subscriptions" -> {
                canvas.drawRoundRect(3f, 7f, 21f, 20f, 3f, 3f, stroke)
                path(6, 3, 18, 3)
                path(7, 12, 16, 12)
                path(7, 16, 12, 16)
            }
            "routes" -> {
                circle(6f, 6f, 3f)
                circle(18f, 18f, 3f)
                path(9, 6, 18, 6, 18, 15)
                path(6, 9, 6, 18, 11, 18)
            }
            "diagnostics" -> {
                circle(12f, 12f, 10f)
                path(5, 12, 9, 12, 11, 7, 14, 17, 16, 12, 19, 12)
            }
            "settings" -> {
                path(3, 6, 12, 6)
                path(18, 6, 21, 6)
                circle(15f, 6f, 2.4f)
                path(3, 12, 6, 12)
                path(12, 12, 21, 12)
                circle(9f, 12f, 2.4f)
                path(3, 18, 12, 18)
                path(18, 18, 21, 18)
                circle(15f, 18f, 2.4f)
            }
        }
    }
}

@android.annotation.SuppressLint("ViewConstructor")
internal class PowerMark(
    context: Context,
    private val design: Design,
    private val active: Boolean,
) : View(context) {
    private val paint =
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeCap = Paint.Cap.ROUND
        }
    private var fraction = 1f
    private var animation: ValueAnimator? = null

    fun pulse() {
        animation?.cancel()
        if (!ValueAnimator.areAnimatorsEnabled()) return
        animation =
            ValueAnimator.ofFloat(0f, 1f).apply {
                duration = 950
                interpolator = DecelerateInterpolator()
                addUpdateListener {
                    fraction = it.animatedValue as Float
                    invalidate()
                }
                start()
            }
    }

    override fun onDetachedFromWindow() {
        animation?.cancel()
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        val radius = min(width, height) / 2f
        canvas.translate(width / 2f, height / 2f)
        paint.color = design.line
        paint.strokeWidth = context.resources.displayMetrics.density
        canvas.drawCircle(0f, 0f, radius * .81f, paint)
        paint.color = design.accent
        paint.alpha = if (active) 235 else 90
        canvas.drawArc(
            -radius * .81f,
            -radius * .81f,
            radius * .81f,
            radius * .81f,
            -112f,
            44f,
            false,
            paint,
        )
        paint.style = Paint.Style.FILL
        paint.color = if (active) design.raised else design.panel
        canvas.drawCircle(0f, 0f, radius * .67f, paint)
        paint.style = Paint.Style.STROKE
        paint.color = if (active) design.accent else design.dim
        paint.strokeWidth = radius * .04f
        val r = radius * .31f
        canvas.drawArc(-r, -r * .88f, r, r * 1.12f, -53f, 286f, false, paint)
        canvas.drawLine(0f, -r * 1.16f, 0f, 0f, paint)
        if (fraction < 1f) {
            paint.strokeWidth = radius * .018f
            paint.alpha = (190 * (1f - fraction)).toInt()
            canvas.drawCircle(0f, 0f, radius * (.65f + .34f * fraction), paint)
        }
    }
}
