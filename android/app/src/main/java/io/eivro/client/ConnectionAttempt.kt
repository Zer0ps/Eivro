package io.eivro.client

import android.app.Dialog
import android.graphics.Color
import android.graphics.drawable.ColorDrawable
import android.os.SystemClock
import android.view.Window
import android.view.WindowManager
import android.widget.ScrollView
import java.net.UnknownHostException
import org.json.JSONObject

// One short-lived attempt, at most two endpoints. Never retain a server,
// request, exception message or raw core output in the report.
internal class ConnectionAttempt {
    private val began = SystemClock.elapsedRealtime()
    private val events = mutableListOf<String>()
    private var current = ""

    fun step(name: String) {
        finish("готово")
        current = name
    }

    fun transport(stream: JSONObject) {
        val label =
            when (stream.optString("network")) {
                "ws" -> {
                    val alpn = stream.optJSONObject("tlsSettings")?.optJSONArray("alpn")
                    if (alpn?.optString(0) == "http/1.1") "WebSocket · ALPN http/1.1"
                    else "WebSocket"
                }
                "xhttp" -> "XHTTP"
                "grpc" -> "gRPC"
                "httpupgrade" -> "HTTPUpgrade"
                else -> return
            }
        current += " · $label"
    }

    private fun finish(result: String) {
        if (current.isNotEmpty()) {
            val elapsed = SystemClock.elapsedRealtime() - began
            events.add("$elapsed мс · $current — $result")
            current = ""
        }
    }

    // Negative results describe the final (numeric address) HTTPS check.
    fun probeFailed(code: Int) {
        val cause =
            when (code) {
                -1 -> "истекло время ожидания"
                -2 -> "не удалось проверить сертификат TLS"
                -3 -> "соединение закрыто"
                -4 -> "соединение отклонено"
                in -599..-100 -> "HTTP ${-code}"
                else -> "нет ответа"
            }
        finish("последняя проба по IP — $cause")
    }

    fun warning(detail: String): String {
        finish("есть ответ")
        return (events + detail).joinToString("\n\n")
    }

    fun failure(error: Exception): String {
        finish(
            when (error) {
                is UnknownHostException -> "нет доступного IP"
                is SecurityException -> "нет разрешения Android"
                is IllegalArgumentException -> "некорректный параметр"
                else -> "ошибка"
            },
        )
        return events.joinToString("\n\n")
    }
}

internal fun MainActivity.showReport(
    title: String,
    events: List<String>,
    highlightLast: Boolean = false,
) {
    val dialog = Dialog(this)
    dialog.requestWindowFeature(Window.FEATURE_NO_TITLE)
    val scroll = ScrollView(this)
    val content = scroll.column()
    content.background = design.surface(design.panel, 22)
    content.pad(22, 22)
    content.addView(design.label(title, 20, design.text, true))
    for ((index, event) in events.withIndex()) {
        val final = highlightLast && index == events.lastIndex
        content.gap(if (final) 20 else 14)
        val time = if (highlightLast) event.substringBefore(" · ", "") else ""
        if (time.endsWith(" мс")) {
            content.addView(design.label(time, 12, design.dim))
            content.gap(3)
        }
        val text = if (time.endsWith(" мс")) event.substringAfter(" · ") else event
        content.addView(design.label(text, 15, if (final) design.caution else design.text, final))
    }
    content.gap(22)
    content.addView(design.action("Закрыть", false) { dialog.dismiss() }, MATCH, WRAP)
    dialog.setContentView(scroll)
    val window = dialog.window ?: return
    window.setBackgroundDrawable(ColorDrawable(Color.TRANSPARENT))
    if (!BuildConfig.QA) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    window.setLayout(
        minOf(dp(420), windowManager.currentWindowMetrics.bounds.width() - dp(36)),
        WRAP,
    )
    dialog.setCanceledOnTouchOutside(true)
    dialog.show()
}
