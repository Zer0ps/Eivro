package io.eivro.client

import android.net.VpnService
import org.json.JSONArray
import org.json.JSONObject

internal class Problem(val text: String) : Exception()

internal object Profiles {
    init {
        System.loadLibrary("eivro")
    }

    private external fun decode(input: ByteArray, headers: ByteArray): ByteArray

    private external fun config(input: ByteArray): ByteArray

    private external fun normalize(input: ByteArray): ByteArray

    external fun separateConnections(input: ByteArray): Boolean

    fun rules(input: List<String>) =
        response(normalize(JSONArray(input).toString().toByteArray()))
            .getJSONArray("rules")
            .strings()

    private fun response(bytes: ByteArray): JSONObject {
        val result = JSONObject(String(bytes, Charsets.UTF_8))
        if (result.has("error")) throw Problem(result.getString("error"))
        return result
    }

    fun parse(bytes: ByteArray, headers: Map<String, String>): JSONObject =
        response(decode(bytes, JSONObject(headers).toString().toByteArray()))

    fun configuration(
        uri: String,
        ip: String,
        bypass: List<String>,
        attempt: ConnectionAttempt? = null,
    ): ByteArray {
        val request =
            JSONObject().put("uri", uri).put("endpoint", ip).put("bypass", JSONArray(bypass))
        val data = config(request.toString().toByteArray())
        val config = response(data)
        if (attempt != null) {
            val stream =
                config.optJSONArray("outbounds")?.optJSONObject(0)?.optJSONObject("streamSettings")
            if (stream != null) attempt.transport(stream)
        }
        return data
    }
}

internal object NativeTunnel {
    init {
        System.loadLibrary("tunnel")
    }

    external fun start(vpn: VpnService, config: ByteArray, fd: Int): Int

    external fun stop()

    external fun cancel()

    external fun check(config: ByteArray): Int

    external fun probe(): Int
}
