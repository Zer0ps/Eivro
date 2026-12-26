package io.eivro.client

import android.content.Intent
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.NetworkCapabilities
import android.provider.Settings
import android.widget.Switch
import java.net.URL
import javax.net.ssl.HttpsURLConnection

internal fun MainActivity.openSystemVpn() {
    runCatching { startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
        .onFailure { showError("Откройте настройки VPN в Android.") }
}

internal fun MainActivity.routesPage() {
    val count = prefs.excluded.size
    if (app.session.lockdown) {
        note(
            "Android блокирует соединения без VPN. Исключения сохранены и действуют только без блокировки.",
            true,
        )
        body.gap(12)
    }
    body.addView(
        design.item("Приложения", if (count > 0) "Вне VPN · $count" else "Все через VPN") {
            go(Page.APPS)
        },
        MATCH,
        WRAP,
    )
    body.gap(10)
    body.addView(
        design.item(
            "Исключения",
            if (prefs.bypass.isEmpty()) "Домены и IP-сети" else "Напрямую · ${prefs.bypass.size}",
        ) {
            go(Page.RULES)
        },
        MATCH,
        WRAP,
    )
    section("DNS через VPN")
    val field = design.field("IPv4 или IPv6").apply { setText(prefs.dns) }
    body.addView(field, MATCH, WRAP)
    note(
        "Запросы к этому DNS проходят через сервер VPN. Настройки частного DNS Android могут иметь приоритет.",
    )
    body.gap(14)
    body.addView(
        design.action("Сохранить DNS", false) {
            val ip = field.text.toString().trim()
            val parsed = runCatching { InetAddresses.parseNumericAddress(ip) }.getOrNull()
            if (
                parsed == null ||
                    parsed.isAnyLocalAddress ||
                    parsed.isLoopbackAddress ||
                    parsed.isMulticastAddress ||
                    parsed.isLinkLocalAddress ||
                    ip == "255.255.255.255"
            ) {
                field.error = "Нужен адрес DNS-сервера"
            } else {
                applyNetwork { it.copy(dns = ip) }
            }
        },
        MATCH,
        WRAP,
    )
}

private fun MainActivity.applyNetwork(change: (Preferences) -> Preferences) {
    val restart = app.session.phase != Phase.OFF
    fun apply() =
        app.save(change) { success ->
            if (success) {
                if (restart && app.session.phase != Phase.OFF) TunnelService.start(this, true)
                go(Page.ROUTES)
                showError("Настройки сохранены")
            }
        }
    if (restart)
        confirm(
            "Применить изменения?",
            "Eivro переподключится к выбранному серверу.",
            "Применить",
            ::apply,
        )
    else apply()
}

internal fun MainActivity.appsPage() {
    val apps = installed
    if (apps == null) {
        note("Получаем список приложений…")
        tasks.execute {
            val list =
                packageManager
                    .queryIntentActivities(
                        Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),
                        0,
                    )
                    .filterNot { it.activityInfo.packageName == packageName }
                    .map { it.activityInfo.packageName to it.loadLabel(packageManager).toString() }
                    .distinctBy { it.first }
                    .sortedBy { it.second.lowercase() }
            runOnUiThread {
                installed = list
                if (page == Page.APPS) render()
            }
        }
        return
    }
    note("Отметьте приложения, которые должны работать вне VPN.")
    body.gap(12)
    val rows = apps.map { (id, name) -> ChoiceRow(id, name, id) }
    val apply =
        design.action(getString(R.string.save_count, selectedApps.size)) {
            val packages = selectedApps.toList().sorted()
            if (packages == prefs.excluded) go(Page.ROUTES)
            else applyNetwork { it.copy(excluded = packages) }
        }
    picker(rows, { it.key in selectedApps }) {
        if (!selectedApps.add(it.key)) selectedApps.remove(it.key)
        apply.text = getString(R.string.save_count, selectedApps.size)
    }
    body.gap(8)
    body.addView(apply, MATCH, WRAP)
}

internal fun MainActivity.rulesPage() {
    section("Направлять в обход VPN")
    val input =
        design.field("example.org\n*.example.org\n192.168.0.0/16", true).apply {
            minLines = 6
            setText(ruleInput)
            watch { ruleInput = it }
        }
    body.addView(input, MATCH, WRAP)
    note(
        "Один адрес на строку. Для доменов нужен видимый HTTP Host или TLS SNI. Если имя скрыто, действует маршрут VPN.",
    )
    body.gap(14)
    body.addView(
        design.action("Сохранить") {
            try {
                val rules =
                    Profiles.rules(
                        ruleInput.lines().map(String::trim).filter(String::isNotEmpty).distinct(),
                    )
                applyNetwork { it.copy(bypass = rules) }
            } catch (e: Problem) {
                input.error = e.text
            }
        },
        MATCH,
        WRAP,
    )
}

internal fun MainActivity.settingsPage() {
    val values = listOf("system", "light", "dark")
    val options = listOf("Как на устройстве", "Светлая", "Тёмная")
    val selected = values.indexOf(prefs.theme).coerceAtLeast(0)
    body.addView(
        design.item("Тема", options[selected]) {
            choice("Оформление", options, selected) { index ->
                app.save({ it.copy(theme = values[index]) })
            }
        },
        MATCH,
        WRAP,
    )
    body.gap(10)
    val toggle =
        Switch(this).apply {
            isChecked = prefs.reducedMotion
            contentDescription = "Уменьшить движение"
            setOnCheckedChangeListener { _, on -> app.save({ it.copy(reducedMotion = on) }) }
        }
    body.addView(
        row().apply {
            background = design.surface()
            pad(17, 14)
            flex(design.label("Уменьшить движение", 16, design.text, true))
            addView(toggle, WRAP, WRAP)
            setOnClickListener { toggle.toggle() }
        },
        MATCH,
        WRAP,
    )
    section("Система")
    body.addView(
        design.item("Плитка VPN", "Добавить в шторку", "add") { requestVpnTile() },
        MATCH,
        WRAP,
    )
    body.gap(10)
    body.addView(
        design.item("Постоянный VPN", "Настройки Android") {
            openSystemVpn()
        },
        MATCH,
        WRAP,
    )
    note("При блокировке соединений без VPN исключения приостанавливаются.")
    body.gap(28)
    body.addView(design.label("Eivro ${BuildConfig.VERSION_NAME}", 16, design.text, true))
    note("Xray 26.12.22 · Настройки шифруются на устройстве.")
    body.gap(12)
    body.addView(
        design.action("Лицензии", false) {
            val files = listOf("LICENSE", "xray.LICENSE", "Inter.LICENSE")
            choice("Лицензии", listOf("Eivro", "Xray", "Inter"), -1) { index ->
                val text = assets.open(files[index]).bufferedReader().use { it.readText() }
                confirm("Лицензия", text, "Готово") {}
            }
        },
    )
}

internal fun MainActivity.checkPage() {
    val phase = app.session.phase
    val isOn = phase == Phase.ON
    val block = body.column()
    block.background = design.surface()
    block.pad(20, 22)
    block.addView(design.label("ДИАГНОСТИКА  ·  BETA", 12, design.accent, true))
    block.gap(14)
    block.addView(
        design.label(
            if (diagnostic.isEmpty()) {
                if (isOn) "Проверить VPN" else "Проверить сеть"
            } else diagnostic.substringBefore('\n'),
            23,
            design.text,
            true,
        ),
    )
    block.gap(8)
    val info =
        if (diagnostic.isNotEmpty()) diagnostic.substringAfter('\n', "")
        else if (isOn) "Проверим DNS и HTTPS через подключение и отдельно через ядро."
        else "VPN выключен. Проверка обратится к example.com через сеть устройства."
    block.addView(design.label(info, 15, design.dim))
    block.gap(22)
    block.addView(
        design
            .action(
                if (diagnosticBusy) "Проверка…"
                else if (diagnostic.isEmpty()) "Проверить" else "Проверить снова",
            ) {
                runDiagnostic()
            }
            .apply {
                isEnabled = !diagnosticBusy && (isOn || phase == Phase.OFF)
                if (!isEnabled) alpha = .55f
            },
        MATCH,
        WRAP,
    )
    if (isOn) {
        section("Текущее подключение")
        body.addView(design.item(app.session.name, "DNS · ${prefs.dns}", ""), MATCH, WRAP)
    }
}

private fun MainActivity.runDiagnostic() {
    val session = app.session
    val networkManager = getSystemService(ConnectivityManager::class.java)
    val network = networkManager.activeNetwork
    val vpn = session.phase == Phase.ON
    diagnosticBusy = true
    render()
    tasks.execute {
        val answer =
            try {
                if (network == null) throw Problem("Проверьте Wi-Fi или мобильную сеть.")
                if (
                    vpn &&
                        networkManager
                            .getNetworkCapabilities(network)
                            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) != true
                ) {
                    throw Problem(
                        "Android не использует VPN для Eivro. Проверьте системные настройки.",
                    )
                }
                if (network.getAllByName("example.com").isEmpty())
                    throw java.net.UnknownHostException()
                val connection =
                    network.openConnection(URL("https://example.com/")) as HttpsURLConnection
                try {
                    connection.instanceFollowRedirects = false
                    connection.connectTimeout = 5000
                    connection.readTimeout = 5000
                    if (connection.responseCode != 200)
                        throw Problem("Сайт перенаправил запрос или вернул ошибку.")
                } finally {
                    connection.disconnect()
                }
                if (vpn && NativeTunnel.probe() <= 0) {
                    "Сайт доступен\nПроверка выбранного VPN-сервера не прошла. Проверьте исключения."
                } else {
                    "Соединение работает\nDNS и HTTPS доступны" +
                        if (vpn) ". Сервер VPN ответил." else " через сеть устройства."
                }
            } catch (e: Exception) {
                "Не удалось открыть сайт\n" + describeFailure(e)
            }
        runOnUiThread {
            diagnosticBusy = false
            diagnostic =
                if (app.session !== session || network != networkManager.activeNetwork) {
                    "Сеть изменилась\nЗапустите проверку снова."
                } else answer
            if (page == Page.CHECK) render()
        }
    }
}
