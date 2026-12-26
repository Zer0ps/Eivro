package io.eivro.client

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import org.json.JSONArray
import org.json.JSONObject

internal fun JSONArray.records() = List(length()) { getJSONObject(it) }

internal fun JSONArray.strings() = List(length()) { getString(it) }

internal data class Server(val name: String, val uri: String, val host: String, val kind: String) {
    override fun toString() = "Server(redacted)"

    // The URI fragment is a display label. Preserve the active session on a
    // label-only change, but compare the full credentials, host and query.
    fun sameConnection(other: Server?) =
        other != null &&
            (uri == other.uri || uri.substringBefore('#') == other.uri.substringBefore('#'))

    val separateConnections by lazy {
        (kind == "trojan" || kind == "shadowsocks" || kind == "hysteria2") &&
            Profiles.separateConnections(uri.toByteArray())
    }

    val plainProxy
        get() = kind == "socks5" || kind == "http"

    val protocolName
        get() =
            when (kind) {
                "shadowsocks" -> "Shadowsocks"
                "vmess" -> "VMess"
                "trojan" -> "Trojan"
                "hysteria2" -> "Hysteria2"
                else -> kind.uppercase()
            }

    fun json() = JSONObject().put("name", name).put("uri", uri).put("host", host).put("kind", kind)

    companion object {
        fun read(v: JSONObject) =
            Server(
                v.getString("name"),
                v.getString("uri"),
                v.getString("host"),
                v.getString("kind"),
            )
    }
}

internal data class Group(
    val title: String,
    val source: String,
    val servers: List<Server>,
    val id: String = UUID.randomUUID().toString(),
    val selected: Int = 0,
    val interval: Int = 0,
    val hours: Int = 0,
    val updated: Long = System.currentTimeMillis(),
    val unavailable: List<String> = emptyList(),
    val ca: String = "",
    val failure: String = "",
    val retryAt: Long = 0,
    val expires: Long = 0,
    val remaining: Long = -1,
) {
    override fun toString() = "Group(redacted)"

    val server
        get() = servers.getOrNull(selected)

    val frequency
        get() = if (interval == 0) hours else interval

    val scheduled
        get() = source.isNotEmpty() && frequency in 1..720

    val due
        get() = maxOf(updated + frequency * 3_600_000L, retryAt)

    fun json() =
        JSONObject()
            .put("title", title)
            .put("source", source)
            .put("id", id)
            .put("selected", selected)
            .put("servers", JSONArray(servers.map { it.json() }))
            .put("interval", interval)
            .put("hours", hours)
            .put("updated", updated)
            .put("unavailable", JSONArray(unavailable))
            .put("ca", ca)
            .put("failure", failure)
            .put("retryAt", retryAt)
            .put("expires", expires)
            .put("remaining", remaining)

    fun refreshed(fresh: Group): Group {
        val previous = server
        val same = fresh.servers.indexOfFirst { it.uri == previous?.uri }
        val index =
            if (same >= 0) same
            else {
                // A provider can rename a node, rotate its credentials or reorder
                // nodes sharing a label. Never resolve an ambiguous name by list order.
                val candidates = fresh.servers.indices
                val matching = candidates.filter { fresh.servers[it].name == previous?.name }
                fun sameHost(i: Int) =
                    previous != null &&
                        fresh.servers[i].host == previous.host &&
                        fresh.servers[i].kind == previous.kind
                candidates.singleOrNull { fresh.servers[it].sameConnection(previous) }
                    ?: matching.singleOrNull(::sameHost)
                    ?: matching.singleOrNull()?.takeUnless { fresh.servers[it].plainProxy }
                    ?: candidates.singleOrNull(::sameHost)
                    ?: fresh.selected
            }
        return fresh.copy(id = id, selected = index, interval = interval, title = title)
    }

    companion object {
        fun read(v: JSONObject) =
            Group(
                v.getString("title"),
                v.getString("source"),
                v.getJSONArray("servers").records().map(Server::read),
                v.getString("id"),
                v.getInt("selected"),
                v.getInt("interval"),
                v.getInt("hours"),
                v.getLong("updated"),
                v.getJSONArray("unavailable").strings(),
                v.optString("ca"),
                v.optString("failure"),
                v.optLong("retryAt"),
                v.optLong("expires"),
                v.optLong("remaining", -1),
            )
    }
}

internal data class Preferences(
    val groups: List<Group> = emptyList(),
    val active: String = "",
    val excluded: List<String> = emptyList(),
    val bypass: List<String> = emptyList(),
    val dns: String = "1.1.1.1",
    val theme: String = "system",
    val reducedMotion: Boolean = false,
) {
    val group
        get() = groups.firstOrNull { it.id == active }

    val server
        get() = group?.server

    val nextUpdate
        get() = groups.asSequence().filter { it.scheduled }.minOfOrNull { it.due }

    fun replace(group: Group): Preferences {
        val list = groups.map { if (it.id == group.id) group else it }
        return copy(groups = list)
    }

    fun json() =
        JSONObject()
            .put("version", 1)
            .put("groups", JSONArray(groups.map { it.json() }))
            .put("active", active)
            .put("excluded", JSONArray(excluded))
            .put("bypass", JSONArray(bypass))
            .put("dns", dns)
            .put("theme", theme)
            .put("reducedMotion", reducedMotion)

    companion object {
        fun read(v: JSONObject): Preferences {
            if (v.getInt("version") != 1) throw Problem("Обновите Eivro для чтения настроек.")
            return Preferences(
                v.getJSONArray("groups").records().map(Group::read),
                v.getString("active"),
                v.getJSONArray("excluded").strings(),
                v.getJSONArray("bypass").strings(),
                v.getString("dns"),
                v.getString("theme"),
                v.optBoolean("reducedMotion"),
            )
        }
    }
}

// One process, one serial writer. Never overwrite encrypted state after a failed read.
internal class Store(context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "profiles-v1"))
    private val alias = "io.eivro.client.private.v1"
    private val maxBytes = 16 * 1024 * 1024
    private val key: SecretKey by lazy {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val existing = store.getKey(alias, null) as? SecretKey
        existing
            ?: run {
                if (file.baseFile.exists())
                    throw Problem("Ключ хранилища недоступен. Проверьте блокировку устройства.")
                val generator =
                    KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                generator.init(
                    KeyGenParameterSpec.Builder(
                            alias,
                            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                        )
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(256)
                        .build(),
                )
                generator.generateKey()
            }
    }

    fun read(): Preferences {
        if (!file.baseFile.exists()) return Preferences()
        if (file.baseFile.length() !in 28L..(maxBytes.toLong() + 28))
            throw Problem("Неверный размер хранилища.")
        val payload = file.readFully()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, payload, 0, 12))
        val clear = cipher.doFinal(payload, 12, payload.size - 12)
        return try {
            Preferences.read(JSONObject(String(clear, Charsets.UTF_8)))
        } finally {
            clear.fill(0)
        }
    }

    fun save(value: Preferences) {
        val clear = value.json().toString().toByteArray()
        if (clear.size > maxBytes) throw Problem("Хранилище заполнено. Удалите ненужную подписку.")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        check(cipher.iv.size == 12)
        val payload =
            try {
                cipher.doFinal(clear)
            } finally {
                clear.fill(0)
            }
        val out = file.startWrite()
        try {
            out.write(cipher.iv)
            out.write(payload)
            file.finishWrite(out)
        } catch (error: Exception) {
            file.failWrite(out)
            throw error
        }
    }
}
