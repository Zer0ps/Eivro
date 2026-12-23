package io.eivro.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.InetAddresses
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import java.net.Inet4Address
import java.net.InetAddress
import java.net.UnknownHostException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

class TunnelService : VpnService() {
    private val app
        get() = application as Eivro

    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val notifications by lazy { getSystemService(NotificationManager::class.java) }
    private val main = Handler(Looper.getMainLooper())
    private val generation = AtomicLong()
    private val available = linkedSetOf<Network>()
    private var uplink: Network? = null
    private var requested = false
    private var registered = false
    private var pending: Runnable? = null
    private var options: Preferences? = null

    // Only the serial engine executor touches the descriptor and Xray instance.
    private var tun: ParcelFileDescriptor? = null
    private var started = false

    // DnsResolver installs its own listener on CancellationSignal. Cancel the
    // waiting future independently, even if Android suppresses the callback.
    private class Lookup {
        val signal = CancellationSignal()
        val result = CompletableFuture<List<InetAddress>>()

        fun cancel() {
            result.cancel(false)
            signal.cancel()
        }
    }

    @Volatile private var lookup: Lookup? = null
    @Volatile private var probing = false

    private fun advance(): Long {
        val next = generation.incrementAndGet()
        lookup?.cancel()
        if (probing) NativeTunnel.cancel()
        return next
    }

    override fun onCreate() {
        super.onCreate()
        app.refreshVpnPolicy = ::refreshPolicy
        notifications.createNotificationChannel(
            NotificationChannel(CHANNEL, "VPN", NotificationManager.IMPORTANCE_LOW),
        )
    }

    private fun refreshPolicy() {
        if (!requested) return
        val current = app.session
        if (
            isLockdownEnabled != current.lockdown &&
                options?.let { it.excluded.isNotEmpty() || it.bypass.isNotEmpty() } == true
        ) {
            reconnect()
        } else if (isAlwaysOn != current.alwaysOn || isLockdownEnabled != current.lockdown) {
            state(current.phase, current.message, current.details)
        }
    }

    private fun notification(message: String): Notification {
        val open =
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_IMMUTABLE,
            )
        val stop =
            PendingIntent.getService(
                this,
                1,
                Intent(this, TunnelService::class.java).setAction(STOP),
                PendingIntent.FLAG_IMMUTABLE,
            )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.shield)
            .setContentTitle("Eivro")
            .setContentText(message)
            .setOngoing(true)
            .setContentIntent(open)
            .setOnlyAlertOnce(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .apply {
                if (!isAlwaysOn)
                    addAction(Notification.Action.Builder(null, "Отключить", stop).build())
            }
            .build()
    }

    private fun state(phase: Phase, message: String = "", details: String = "") {
        app.publish(
            SessionState(phase, message, options?.server, isAlwaysOn, isLockdownEnabled, details),
        )
        val label =
            when (phase) {
                Phase.STARTING -> "Подключение…"
                Phase.WAITING -> "Ждём сеть"
                Phase.ON ->
                    when {
                        message.isNotEmpty() -> message
                        options?.server?.plainProxy == true -> "Прокси без шифрования"
                        else -> "VPN подключён"
                    }
                else -> "Отключение…"
            }
        notifications.notify(NOTIFICATION, notification(label))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == STOP) {
            if (requested && isAlwaysOn) {
                refreshPolicy()
                return START_STICKY
            }
            stopTunnel()
            return START_NOT_STICKY
        }
        // Never tear down a working connection for an unapproved subscription
        // change, including a scheduled refresh racing with a settings edit.
        val replacement = if (requested && intent?.action == RESTART) app.prefs else null
        if (replacement?.server?.let(app::needsConsent) == true) {
            app.publish(app.session.copy(message = "Выберите прокси и подтвердите подключение."))
            return START_STICKY
        }
        startForeground(NOTIFICATION, notification("Подключение…"))
        if (requested && intent?.action != RESTART) {
            refreshPolicy()
            state(app.session.phase, app.session.message, app.session.details)
            return START_STICKY
        }
        requested = true
        val ticket = advance()
        options = null
        app.publish(SessionState(Phase.STARTING))
        app.afterLoad { loaded ->
            val settings = replacement ?: loaded
            val server = settings?.server
            if (!requested || ticket != generation.get()) return@afterLoad
            if (server == null || prepare(this) != null) {
                stopTunnel(
                    "Выберите сервер и разрешите VPN в Eivro.",
                    if (server == null) "Нет выбранного профиля."
                    else "Android ожидает разрешение на VPN.",
                )
                return@afterLoad
            }
            if (app.needsConsent(server)) {
                stopTunnel(
                    "Подтвердите подключение к прокси в Eivro.",
                    "Прокси без шифрования. Автоматический запуск запрещён.",
                )
                return@afterLoad
            }
            options = settings
            try {
                if (!registered) {
                    val request =
                        NetworkRequest.Builder()
                            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                            .build()
                    connectivity.registerBestMatchingNetworkCallback(request, networks, main)
                    registered = true
                }
                reconnect()
            } catch (_: Exception) {
                stopTunnel(
                    "Не удалось получить состояние сети.",
                    "Не удалось зарегистрировать наблюдение за сетью Android.",
                )
            }
        }
        return START_STICKY
    }

    private val networks =
        object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                if (!requested) return
                available.add(network)
                if (uplink != network) {
                    uplink = network
                    reconnect()
                }
            }

            override fun onLost(network: Network) {
                available.remove(network)
                if (requested && uplink == network) {
                    uplink = available.lastOrNull()
                    reconnect()
                }
            }
        }

    private fun reconnect() {
        if (!requested) return
        val saved = options ?: return
        // Lockdown must keep the tunnel usable without honoring or losing
        // the exclusions the user saved outside that mode.
        val settings =
            if (isLockdownEnabled) saved.copy(excluded = emptyList(), bypass = emptyList())
            else saved
        pending?.let(main::removeCallbacks)
        val network = uplink
        val ticket = advance()
        if (network == null) {
            state(Phase.WAITING)
            // Keep the existing TUN installed until replaced so traffic cannot
            // escape during a Wi-Fi/mobile handoff.
            engine.execute { if (ticket == generation.get()) stopCore() }
            return
        }
        state(Phase.STARTING)
        pending =
            Runnable {
                engine.execute {
                    if (ticket != generation.get()) return@execute
                    val attempt = ConnectionAttempt()
                    try {
                        establish(settings, network, ticket, attempt)
                    } catch (e: Exception) {
                        val reason = describeFailure(e)
                        val report = attempt.failure(e)
                        main.post { if (ticket == generation.get()) stopTunnel(reason, report) }
                    }
                }
            }
                .also { main.postDelayed(it, 200) }
    }

    private fun resolve(
        network: Network,
        host: String,
        ticket: Long,
        timeout: Long = 8,
    ): List<InetAddress> {
        if (InetAddresses.isNumericAddress(host))
            return listOf(InetAddresses.parseNumericAddress(host))
        val query = Lookup()
        lookup = query
        try {
            if (ticket != generation.get()) return emptyList()
            DnsResolver.getInstance()
                .query(
                    network,
                    host,
                    DnsResolver.FLAG_EMPTY,
                    { it.run() },
                    query.signal,
                    object : DnsResolver.Callback<List<InetAddress>> {
                        override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                            query.result.complete(if (rcode == 0) answer else emptyList())
                        }

                        override fun onError(error: DnsResolver.DnsException) {
                            query.result.complete(emptyList())
                        }
                    },
                )
            return query.result.get(timeout, TimeUnit.SECONDS).distinct()
        } catch (_: java.util.concurrent.TimeoutException) {
            throw UnknownHostException()
        } finally {
            lookup = null
            query.cancel()
        }
    }

    private fun establish(
        settings: Preferences,
        network: Network,
        ticket: Long,
        attempt: ConnectionAttempt,
    ) {
        val server = settings.server ?: throw Problem("Выберите сервер.")
        attempt.step("Поиск адреса сервера")
        val addresses =
            resolve(network, server.host, ticket).filterNot {
                it.isLoopbackAddress || it.isAnyLocalAddress || it.isMulticastAddress
            }
        if (ticket != generation.get()) return
        // Keep the OS address order, but try the other family before a second address of the same
        // family.
        val first = addresses.firstOrNull() ?: throw UnknownHostException()
        val alternate = addresses.firstOrNull { (it is Inet4Address) != (first is Inet4Address) }
        val candidates = listOfNotNull(first, alternate ?: addresses.getOrNull(1))
        attempt.step("Настройка DNS и маршрутов")
        val dns = InetAddresses.parseNumericAddress(settings.dns)
        val builder =
            Builder()
                .setSession("Eivro")
                .setMtu(1400)
                .addAddress("172.31.250.1", 30)
                .addAddress("fdfe:5645:4c55::1", 126)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer(dns)
                .setUnderlyingNetworks(arrayOf(network))
        for (pkg in settings.excluded) {
            try {
                builder.addDisallowedApplication(pkg)
            } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
                // An uninstalled package has no traffic.
            }
        }
        if (ticket != generation.get()) return
        attempt.step("Проверка профиля в Xray")
        val config =
            Profiles.configuration(
                server.uri,
                candidates.first().hostAddress!!,
                settings.bypass,
                attempt,
            )
        if (NativeTunnel.check(config) != 0)
            throw Problem("Ядро отклонило параметры. Обновите подписку.")
        if (ticket != generation.get()) return
        attempt.step("Создание интерфейса VPN")
        val next = builder.establish() ?: throw Problem("Разрешение VPN отозвано.")
        stopCore()
        tun?.close()
        tun = next
        for ((index, address) in candidates.withIndex()) {
            if (ticket != generation.get()) return
            val family = if (address is Inet4Address) "IPv4" else "IPv6"
            attempt.step("Запуск Xray · $family")
            val data =
                if (index == 0) config
                else Profiles.configuration(server.uri, address.hostAddress!!, settings.bypass)
            if (NativeTunnel.start(this, data, next.fd) != 0)
                throw Problem("Не удалось запустить VPN. Проверьте профиль.")
            started = true
            attempt.step("Проверка HTTPS · $family")
            probing = true
            val result =
                try {
                    if (ticket != generation.get()) return
                    NativeTunnel.probe()
                } finally {
                    probing = false
                }
            if (ticket != generation.get()) return
            if (result > 0) {
                // Dialling a hostname through Xray tests the server's resolver.
                // Android apps use the VPN Network's resolver, which may differ.
                val vpn =
                    connectivity.activeNetwork?.takeIf {
                        connectivity
                            .getNetworkCapabilities(it)
                            ?.hasTransport(
                                NetworkCapabilities.TRANSPORT_VPN,
                            ) == true
                    }
                val dnsOk = vpn?.let {
                    runCatching { resolve(it, "example.com", ticket, 2).isNotEmpty() }
                        .getOrDefault(false)
                }
                val detail =
                    when {
                        dnsOk == false -> "DNS внутри VPN не ответил"
                        dnsOk == null && result == 2 -> "HTTPS доступен только по IP в тесте"
                        else -> ""
                    }
                val report = if (detail.isEmpty()) "" else attempt.warning(detail)
                main.post {
                    if (ticket == generation.get())
                        state(
                            Phase.ON,
                            when {
                                dnsOk == false -> "DNS не ответил. Проверьте адрес в маршрутах."
                                dnsOk == null && result == 2 ->
                                    "Сайты по имени не ответили. Откройте проверку."
                                else -> ""
                            },
                            report,
                        )
                }
                return
            }
            attempt.probeFailed(result)
            stopCore()
        }
        throw Problem("Сервер не ответил по HTTPS. Попробуйте другой сервер.")
    }

    private fun stopCore() {
        if (started) {
            NativeTunnel.stop()
            started = false
        }
    }

    private fun clearNetwork() {
        requested = false
        pending?.let(main::removeCallbacks)
        pending = null
        if (registered) {
            connectivity.unregisterNetworkCallback(networks)
            registered = false
        }
        available.clear()
        uplink = null
    }

    private fun releaseTunnel() {
        stopCore()
        tun?.close()
        tun = null
    }

    private fun stopTunnel(reason: String = "", details: String = "") {
        val ticket = advance()
        clearNetwork()
        state(Phase.STOPPING)
        engine.execute {
            releaseTunnel()
            main.post {
                if (ticket == generation.get()) {
                    app.publish(SessionState(Phase.OFF, reason, details = details))
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
    }

    override fun onRevoke() {
        main.post {
            stopTunnel(
                "Система отозвала разрешение VPN.",
                "Android остановил службу VPN. Проверьте, не подключён ли другой VPN.",
            )
        }
    }

    override fun onDestroy() {
        app.refreshVpnPolicy = null
        advance()
        clearNetwork()
        engine.execute(::releaseTunnel)
        if (app.session.phase != Phase.OFF) app.publish(SessionState())
        super.onDestroy()
    }

    companion object {
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 11
        private const val STOP = "io.eivro.client.STOP"
        private const val RESTART = "io.eivro.client.RESTART"
        private val engine = Executors.newSingleThreadExecutor()

        fun start(context: Context, replace: Boolean = false) {
            context.startForegroundService(
                Intent(context, TunnelService::class.java).apply {
                    if (replace) action = RESTART
                },
            )
        }

        fun stop(context: Context) {
            context.startService(Intent(context, TunnelService::class.java).setAction(STOP))
        }
    }
}
