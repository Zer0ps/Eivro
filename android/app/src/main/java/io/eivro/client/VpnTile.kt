package io.eivro.client

import android.app.PendingIntent
import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.provider.Settings
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

// Observe the service only while SystemUI is listening. Re-read its actual state
// on every bind, including after process death or a change of VPN owner.
class VpnTile : TileService() {
    private val app
        get() = application as Eivro

    private val listener = { refresh() }

    override fun onStartListening() {
        super.onStartListening()
        app.refreshVpnPolicy?.invoke()
        app.listen(listener)
        refresh()
    }

    override fun onStopListening() {
        app.remove(listener)
        super.onStopListening()
    }

    override fun onDestroy() {
        app.remove(listener)
        super.onDestroy()
    }

    private fun refresh() {
        val session = app.session
        val tile = qsTile ?: return
        val label =
            when (session.phase) {
                Phase.ON -> "Подключено"
                Phase.STARTING -> "Подключение…"
                Phase.WAITING -> "Ждём сеть"
                Phase.STOPPING -> "Отключение…"
                Phase.OFF ->
                    when {
                        app.storageFailure -> "Откройте Eivro"
                        !app.loaded -> "Загрузка…"
                        session.message.isNotEmpty() -> "Ошибка подключения"
                        app.prefs.server == null -> "Добавьте сервер"
                        app.prefs.server?.plainProxy == true -> "Откройте Eivro"
                        else -> "Отключено"
                    }
            }
        val state =
            when (session.phase) {
                Phase.ON -> Tile.STATE_ACTIVE
                Phase.STOPPING -> Tile.STATE_UNAVAILABLE
                else -> Tile.STATE_INACTIVE
            }
        if (tile.state == state && tile.subtitle == label) return
        tile.state = state
        tile.subtitle = label
        tile.stateDescription = label
        tile.updateTile()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) unlockAndRun(::toggle) else toggle()
    }

    private fun toggle() {
        val session = app.session
        try {
            when {
                session.phase == Phase.STOPPING -> return
                session.alwaysOn -> open(Intent(Settings.ACTION_VPN_SETTINGS))
                session.phase != Phase.OFF -> TunnelService.stop(this)
                app.prefs.server?.let(app::needsConsent) != false ||
                    VpnService.prepare(this) != null -> openApp()
                else -> TunnelService.start(this)
            }
        } catch (_: RuntimeException) {
            // OEM background launch policies can require foreground interaction.
            runCatching { openApp() }
        }
    }

    private fun openApp() = open(Intent(this, MainActivity::class.java))

    private fun open(intent: Intent) {
        startActivityAndCollapse(
            PendingIntent.getActivity(
                this,
                2,
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                PendingIntent.FLAG_IMMUTABLE,
            ),
        )
    }
}

internal fun MainActivity.requestVpnTile() {
    val manual = "Откройте шторку и добавьте Eivro через редактирование плиток."
    try {
        getSystemService(StatusBarManager::class.java).requestAddTileService(
            ComponentName(this, VpnTile::class.java),
            getString(R.string.app_name),
            Icon.createWithResource(this, R.drawable.tile),
            mainExecutor,
        ) { result ->
            when (result) {
                StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED -> showError("Плитка добавлена")
                StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED ->
                    showError("Eivro уже в шторке")
                StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED -> Unit
                else -> showError(manual)
            }
        }
    } catch (_: RuntimeException) {
        showError(manual)
    }
}
