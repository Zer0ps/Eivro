package io.eivro.client

import android.os.SystemClock
import android.util.Base64
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.SocketTimeoutException
import java.net.URI
import java.net.UnknownHostException
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateExpiredException
import java.security.cert.CertificateFactory
import java.security.cert.CertificateNotYetValidException
import java.security.cert.X509Certificate
import java.util.zip.GZIPInputStream
import java.util.zip.InflaterInputStream
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

internal const val MAX_IMPORT = 2 * 1024 * 1024

internal fun InputStream.readBounded(limit: Int, deadline: Long = Long.MAX_VALUE): ByteArray {
    val result = ByteArrayOutputStream()
    val buffer = ByteArray(16384)
    while (true) {
        if (SystemClock.elapsedRealtime() >= deadline) throw SocketTimeoutException()
        val n = read(buffer)
        if (n < 0) break
        if (result.size() + n > limit) throw Problem("Файл слишком большой.")
        result.write(buffer, 0, n)
    }
    return result.toByteArray()
}

internal fun describeFailure(error: Exception): String {
    val causes = generateSequence<Throwable>(error) { it.cause }.take(12).toList()
    return when {
        error is Problem -> error.text
        causes.any { it is CertificateExpiredException } ->
            "Срок сертификата истёк. Проверьте дату на телефоне."
        causes.any { it is CertificateNotYetValidException } ->
            "Сертификат ещё не действует. Проверьте время."
        causes.any { it is SSLPeerUnverifiedException } ->
            "Имя сервера не совпадает с сертификатом."
        causes.any { it is SSLHandshakeException || it is CertificateException } ->
            "Не удалось проверить сертификат. В рабочей сети уточните CA у администратора."
        causes.any { it is UnknownHostException } ->
            "Не найден адрес сервера. Проверьте сеть и обновите подписку."
        causes.any { it is SocketTimeoutException } -> "Истекло время ожидания. Повторите позже."
        else -> "Не удалось завершить операцию. Проверьте сеть и данные подключения."
    }
}

internal fun validSource(source: String): URI {
    val uri =
        try {
            URI(source)
        } catch (_: Exception) {
            throw Problem("Проверьте ссылку подписки.")
        }
    if (
        source.length > 4096 ||
            !uri.scheme.equals("https", true) ||
            uri.host.isNullOrEmpty() ||
            uri.rawUserInfo != null ||
            uri.port == 0 ||
            uri.port > 65535
    ) {
        throw Problem("Нужна HTTPS-ссылка без логина и пароля в адресе.")
    }
    return uri
}

internal object Certificates {
    fun parse(input: ByteArray): X509Certificate {
        if (input.size !in 1..65536) throw Problem("Выберите один сертификат до 64 КиБ.")
        val bytes =
            if (input.first().toInt() == 0x30) input
            else {
                val text = String(input, Charsets.US_ASCII).trim()
                val begin = "-----BEGIN CERTIFICATE-----"
                val end = "-----END CERTIFICATE-----"
                if (!text.startsWith(begin) || !text.endsWith(end))
                    throw Problem("Нужен публичный сертификат CA в PEM или DER.")
                val body = text.removePrefix(begin).removeSuffix(end).filterNot(Char::isWhitespace)
                try {
                    java.util.Base64.getDecoder().decode(body)
                } catch (_: IllegalArgumentException) {
                    throw Problem("Выберите один сертификат без приватного ключа.")
                }
            }
        val stream = ByteArrayInputStream(bytes)
        val ca =
            CertificateFactory.getInstance("X.509").generateCertificate(stream) as X509Certificate
        if (
            stream.available() != 0 || ca.basicConstraints < 0 || ca.keyUsage?.getOrNull(5) == false
        ) {
            throw Problem("Нужен один сертификат центра с правом подписи.")
        }
        ca.checkValidity()
        return ca
    }

    fun fingerprint(ca: X509Certificate): String =
        MessageDigest.getInstance("SHA-256")
            .digest(ca.encoded)
            .joinToString("") {
                "%02X".format(it)
            }
            .chunked(8)
            .joinToString(" ")

    fun context(encoded: String): SSLContext {
        val cert = parse(Base64.decode(encoded, Base64.NO_WRAP))
        // A per-request trust store keeps the platform verifier, including
        // hostname and time checks. Never install the CA in Android itself.
        val factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        factory.init(null as KeyStore?)
        val platform = factory.trustManagers.filterIsInstance<X509TrustManager>().single()
        val store =
            KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                platform.acceptedIssuers.forEachIndexed { index, issuer ->
                    setCertificateEntry("system-$index", issuer)
                }
                setCertificateEntry("user-ca", cert)
            }
        factory.init(store)
        return SSLContext.getInstance("TLS").apply { init(null, factory.trustManagers, null) }
    }
}

internal object Subscriptions {
    fun read(
        bytes: ByteArray,
        fallback: String = "Вручную",
        url: String = "",
        ca: String = "",
        headers: Map<String, String> = emptyMap(),
    ): Group {
        val doc = Profiles.parse(bytes, headers)
        val rejected =
            doc.getJSONArray("unavailable")
                .records()
                .map {
                    it.getString("name") + " · " + it.getString("reason")
                }
                .toMutableList()
        val servers =
            doc.getJSONArray("servers").records().map(Server::read).filter {
                try {
                    val config = Profiles.configuration(it.uri, "192.0.2.1", emptyList())
                    if (NativeTunnel.check(config) != 0) throw Problem("Параметры отклонены ядром")
                    true
                } catch (_: Problem) {
                    rejected.add(it.name + " · Ядро не поддерживает параметры")
                    false
                }
            }
        if (servers.isEmpty())
            throw Problem(
                "Нет совместимых серверов. Проверьте формат у провайдера." +
                    (rejected.firstOrNull()?.let { "\n$it" } ?: ""),
            )
        return Group(
            doc.optString("title").ifBlank { fallback },
            url,
            servers,
            selected = servers.indexOfFirst { !it.plainProxy }.coerceAtLeast(0),
            hours = doc.optInt("hours").takeIf { it in 1..720 } ?: 0,
            unavailable = rejected,
            expires = doc.optLong("expires", 0L),
            remaining = doc.optLong("remaining", -1L),
            ca = ca,
        )
    }

    fun download(source: String, ca: String): Group {
        val initial = validSource(source)
        var url = initial
        val deadline = SystemClock.elapsedRealtime() + 20000L
        for (index in 0..3) {
            val left = (deadline - SystemClock.elapsedRealtime()).toInt()
            if (left <= 0) throw SocketTimeoutException()
            val connection = url.toURL().openConnection() as HttpsURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.useCaches = false
                connection.connectTimeout = minOf(8000, left)
                connection.readTimeout = minOf(8000, left)
                connection.setRequestProperty("User-Agent", "Eivro/${BuildConfig.VERSION_NAME}")
                connection.setRequestProperty("Accept-Encoding", "gzip, identity")
                if (index == 0 && ca.isNotEmpty()) {
                    connection.sslSocketFactory = Certificates.context(ca).socketFactory
                }
                when (val code = connection.responseCode) {
                    301,
                    302,
                    303,
                    307,
                    308 -> {
                        val target =
                            connection.getHeaderField("Location")
                                ?: throw Problem("Нет адреса перенаправления.")
                        url = validSource(url.resolve(target).toString())
                        continue
                    }
                    200 -> Unit
                    401,
                    403,
                    404,
                    410 -> throw Problem("Подписка недоступна. Проверьте ссылку и срок действия.")
                    else -> throw Problem("Сервер подписки вернул HTTP $code. Попробуйте позже.")
                }
                if (connection.contentType.orEmpty().contains("html", true))
                    throw Problem("Вместо подписки открылась страница сайта.")
                val raw = connection.inputStream.use { it.readBounded(MAX_IMPORT, deadline) }
                val bytes =
                    when (connection.contentEncoding.orEmpty().lowercase()) {
                        "",
                        "identity" -> raw
                        "gzip",
                        "x-gzip" ->
                            GZIPInputStream(raw.inputStream()).use {
                                it.readBounded(MAX_IMPORT, deadline)
                            }
                        "deflate" ->
                            InflaterInputStream(raw.inputStream()).use {
                                it.readBounded(MAX_IMPORT, deadline)
                            }
                        else -> throw Problem("Формат сжатия не поддерживается.")
                    }
                val headers =
                    listOf("profile-title", "profile-update-interval", "subscription-userinfo")
                        .mapNotNull { name ->
                            connection
                                .getHeaderField(name)
                                ?.takeIf { it.length <= 4096 }
                                ?.let { name to it }
                        }
                        .toMap()
                return read(bytes, initial.host, source, ca, headers)
            } finally {
                connection.disconnect()
            }
        }
        throw Problem("Слишком много перенаправлений.")
    }
}
