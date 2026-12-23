package io.eivro.client

import android.app.AlertDialog
import android.net.Uri
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.text.method.PasswordTransformationMethod
import android.util.Base64
import android.view.View
import android.view.ViewGroup
import android.widget.BaseAdapter
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ListView
import android.widget.TextView
import java.text.DateFormat
import java.util.Date

internal fun EditText.watch(action: (String) -> Unit) =
    addTextChangedListener(
        object : TextWatcher {
            override fun beforeTextChanged(
                text: CharSequence?,
                start: Int,
                count: Int,
                after: Int,
            ) = Unit

            override fun onTextChanged(text: CharSequence?, start: Int, before: Int, count: Int) =
                Unit

            override fun afterTextChanged(text: Editable?) {
                action(text.toString())
            }
        },
    )

internal fun MainActivity.section(title: String) {
    body.gap(12)
    body.addView(design.label(title, 14, design.dim, true).apply { isAccessibilityHeading = true })
    body.gap(10)
}

internal fun MainActivity.note(value: String, warning: Boolean = false) {
    body.gap(6)
    body.addView(design.label(value, 14, if (warning) design.caution else design.dim), MATCH, WRAP)
}

internal fun MainActivity.choice(
    title: String,
    values: List<String>,
    selected: Int,
    apply: (Int) -> Unit,
) {
    AlertDialog.Builder(
            this,
            if (design.dark) android.R.style.Theme_Material_Dialog_Alert
            else android.R.style.Theme_Material_Light_Dialog_Alert,
        )
        .setTitle(title)
        .setSingleChoiceItems(values.toTypedArray(), selected) { dialog, index ->
            dialog.dismiss()
            apply(index)
        }
        .setNegativeButton("Отмена", null)
        .show()
}

internal fun MainActivity.subscriptionsPage() {
    if (prefs.groups.isEmpty()) {
        body.space(.7f)
        body.addView(design.label("Пока нет серверов", 24, design.text, true))
        note("Сюда можно добавить подписку провайдера, файл или отдельную ссылку.")
        body.gap(22)
        body.addView(design.action("Добавить подключение") { go(Page.IMPORT) }, MATCH, WRAP)
        body.space(1f)
        return
    }
    for (group in prefs.groups) {
        val active = prefs.active == group.id
        val detail = "Серверов: " + group.servers.size + if (active) "   ·   Выбрано" else ""
        val block = body.column()
        block.background = design.surface()
        block.addView(
            design.item(group.title, detail, "forward", false) {
                go(Page.SERVERS, group.id)
            },
            MATCH,
            WRAP,
        )
        val bar = row().apply { pad(9, 8) }
        if (group.source.isNotEmpty()) {
            val refreshing = app.isRefreshing(group.id)
            bar.flex(
                design
                    .action(if (refreshing) "Обновление…" else "Обновить", false) {
                        app.refresh(group)
                    }
                    .apply {
                        isEnabled = !refreshing
                        textSize = 14f
                        minimumHeight = dp(44)
                    },
            )
        } else {
            bar.flex(design.label("Сохранено на устройстве", 13, design.dim).apply { pad(8, 4) })
        }
        val menu = design.control("more", "Управление · ${group.title}") { manageGroup(group) }
        bar.addView(menu, dp(48), dp(48))
        block.addView(bar, MATCH, WRAP)
        if (group.source.isNotEmpty()) {
            val interval = if (group.scheduled) "Авто · ${group.frequency} ч" else "Вручную"
            val date =
                DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                    .format(Date(group.updated))
            note("$interval   ·   $date" + if (group.ca.isEmpty()) "" else "   ·   CA включён")
        }
        if (group.failure.isNotEmpty()) note(group.failure + " Прежние серверы сохранены.", true)
        val details = mutableListOf<String>()
        if (group.expires > 0) {
            details.add(
                "До " +
                    DateFormat.getDateInstance(DateFormat.SHORT).format(Date(group.expires * 1000)),
            )
        }
        if (group.remaining >= 0) {
            details.add(
                "Осталось " +
                    android.text.format.Formatter.formatShortFileSize(this, group.remaining),
            )
        }
        if (details.isNotEmpty()) note(details.joinToString("   ·   "))
        if (group.unavailable.isNotEmpty()) {
            body.addView(
                design
                    .action("Недоступно: " + group.unavailable.size, false) {
                        showReport("Недоступные записи", group.unavailable)
                    }
                    .apply {
                        textSize = 14f
                        background = design.touch(android.graphics.Color.TRANSPARENT)
                    },
            )
        }
        body.gap(18)
    }
}

private fun MainActivity.manageGroup(group: Group) {
    val remote = group.source.isNotEmpty()
    val options =
        if (remote) listOf("Интервал обновления", "Сертификат сети", "Удалить подписку")
        else listOf("Удалить подключение")
    choice(group.title, options, -1) { index ->
        when {
            remote && index == 0 -> {
                val periods = listOf(0, 1, 6, 12, 24, 72, 168, -1)
                val names =
                    listOf(
                        if (group.hours > 0) "По данным провайдера · ${group.hours} ч"
                        else "Провайдер не указал интервал",
                        "Каждый час",
                        "Каждые 6 часов",
                        "Каждые 12 часов",
                        "Ежедневно",
                        "Раз в 3 дня",
                        "Раз в неделю",
                        "Вручную",
                    )
                choice("Обновлять подписку", names, periods.indexOf(group.interval)) { selected ->
                    app.save({ old ->
                        old.updateGroup(group.id) { it.copy(interval = periods[selected]) }
                    })
                }
            }
            remote && index == 1 -> {
                editingCaId = group.id
                go(Page.CA)
            }
            else ->
                if (app.session.alwaysOn && prefs.active == group.id) {
                    showError(
                        "Сначала выберите другую подписку или выключите постоянный VPN в Android.",
                    )
                } else
                    confirm(
                        "Удалить «${group.title}»?",
                        "Локальные данные этой группы будут удалены.",
                        "Удалить",
                    ) {
                        val stop = app.session.phase != Phase.OFF && prefs.active == group.id
                        app.save({ old ->
                            val rest = old.groups.filterNot { it.id == group.id }
                            old.copy(
                                groups = rest,
                                active =
                                    if (group.id == old.active) rest.firstOrNull()?.id.orEmpty()
                                    else old.active,
                            )
                        }) {
                            if (it && stop) TunnelService.stop(this)
                        }
                    }
        }
    }
}

internal fun Preferences.updateGroup(id: String, transform: (Group) -> Group): Preferences {
    val existing = groups.firstOrNull { it.id == id } ?: throw Problem("Подписка уже удалена.")
    return replace(transform(existing))
}

internal fun MainActivity.importPage() {
    val entry =
        design.field("https://… или vless://…", true).apply {
            inputType =
                InputType.TYPE_CLASS_TEXT or
                    InputType.TYPE_TEXT_FLAG_MULTI_LINE or
                    InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or
                    InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            transformationMethod = PasswordTransformationMethod.getInstance()
            setText(draft)
            setSelection(text.length)
            minLines = 4
            maxLines = 8
        }
    section("Подписка или ключ")
    body.addView(entry, MATCH, WRAP)
    if (importProblem.isNotEmpty()) note(importProblem, true)
    val controls = row()
    val visibility =
        design
            .action("Показать", false) {
                val reveal = entry.transformationMethod != null
                entry.transformationMethod =
                    if (reveal) null else PasswordTransformationMethod.getInstance()
                entry.setSelection(entry.text.length)
                (controls.getChildAt(0) as TextView).text = if (reveal) "Скрыть" else "Показать"
            }
            .apply {
                textSize = 14f
                background = design.touch(android.graphics.Color.TRANSPARENT)
            }
    controls.addView(visibility, WRAP, WRAP)
    val ca =
        design
            .action(if (draftCa.isEmpty()) "Сертификат сети" else "CA включён", false) {
                editingCaId = null
                go(Page.CA)
            }
            .apply {
                textSize = 14f
                background = design.touch(android.graphics.Color.TRANSPARENT)
            }
    controls.flex(ca)
    body.addView(controls, MATCH, WRAP)
    fun updateCa() {
        ca.visibility = if (draft.trim().startsWith("https://", true)) View.VISIBLE else View.GONE
        ca.text = if (draftCa.isEmpty()) "Сертификат сети" else "CA включён"
    }
    updateCa()
    entry.watch {
        if (it != draft) draftCa = ""
        draft = it
        updateCa()
    }
    body.gap(6)
    val submit =
        design
            .action(if (app.importing) "Проверка…" else "Добавить") {
                val value = draft.trim()
                if (value.isEmpty()) {
                    entry.error = "Вставьте ссылку или выберите файл"
                } else {
                    val anchor = draftCa
                    importGroup {
                        if (value.startsWith("https://", true))
                            Subscriptions.download(value, anchor)
                        else Subscriptions.read(value.toByteArray())
                    }
                }
            }
            .apply { isEnabled = !app.importing }
    body.addView(submit, MATCH, WRAP)
    body.gap(10)
    body.addView(
        design
            .action("Выбрать файл", false) { chooseFile(MainActivity.FILE) }
            .apply { isEnabled = !app.importing },
        MATCH,
        WRAP,
    )
    note("Поддерживаются ссылки, Base64, Clash YAML, JSON и архивы до 2 МиБ.")
}

private fun MainActivity.importGroup(load: () -> Group) {
    importProblem = ""
    app.add(load) { success ->
        if (isDestroyed || isFinishing) return@add
        if (success) {
            importProblem = ""
            draft = ""
            draftCa = ""
            if (page == Page.IMPORT)
                go(if (prefs.groups.size == 1) Page.HOME else Page.SUBSCRIPTIONS)
        } else if (page == Page.IMPORT) render()
    }
    if (page == Page.IMPORT) render()
}

internal fun MainActivity.receiveFile(code: Int, uri: Uri) {
    if (uri.scheme != "content") {
        showError("Выберите файл на устройстве.")
        return
    }
    if (code == MainActivity.FILE && page == Page.IMPORT) {
        importGroup {
            val bytes =
                contentResolver.openInputStream(uri)?.use { it.readBounded(MAX_IMPORT) }
                    ?: throw Problem("Не удалось прочитать файл.")
            Subscriptions.read(bytes, "Из файла")
        }
    } else if (code == MainActivity.CA_FILE && page == Page.CA) {
        val id = editingCaId
        tasks.execute {
            try {
                val bytes =
                    contentResolver.openInputStream(uri)?.use { it.readBounded(65536) }
                        ?: throw Problem("Не удалось открыть CA.")
                val cert = Certificates.parse(bytes)
                val details =
                    cert.subjectX500Principal.name +
                        "\nДо " +
                        DateFormat.getDateInstance().format(cert.notAfter) +
                        "\nSHA-256\n" +
                        Certificates.fingerprint(cert)
                val encoded = Base64.encodeToString(cert.encoded, Base64.NO_WRAP)
                runOnUiThread {
                    if (page == Page.CA && editingCaId == id && !isDestroyed) {
                        confirm(
                            "Доверять для этой подписки?",
                            details +
                                "\n\nВладелец CA с доступом к сети сможет читать и изменять подписку. Сверьте отпечаток с администратором.",
                            "Доверять",
                        ) {
                            setTrust(encoded)
                        }
                    }
                }
            } catch (e: Exception) {
                runOnUiThread { showError(describeFailure(e)) }
            }
        }
    }
}

private fun MainActivity.setTrust(certificate: String) {
    val id = editingCaId
    if (id == null) {
        importProblem = ""
        draftCa = certificate
        go(Page.IMPORT)
    } else {
        app.save({ old -> old.updateGroup(id) { it.copy(ca = certificate, failure = "") } }) {
            if (it) go(Page.SUBSCRIPTIONS)
        }
    }
}

internal fun MainActivity.caPage() {
    val group = prefs.groups.firstOrNull { it.id == editingCaId }
    val source = group?.source ?: draft.trim()
    val host =
        try {
            validSource(source).host
        } catch (_: Exception) {
            note("Введите полную HTTPS-ссылку подписки.", true)
            return
        }
    val cert = group?.ca ?: draftCa
    val title = row()
    title.flex(design.label(host, 20, design.text, true))
    title.addView(
        design
            .action("?", false) {
                confirm(
                    "Дополнительный CA",
                    "Корпоративная сеть может выдавать собственные HTTPS-сертификаты. Для этой подписки будет добавлен один CA. Имя сервера и срок действия по-прежнему проверяются.",
                    "Понятно",
                ) {}
            }
            .apply { contentDescription = "Что такое дополнительный CA" },
        dp(48),
        dp(48),
    )
    body.addView(title, MATCH, WRAP)
    note("Только для этой подписки. Перенаправления используют системную проверку.")
    if (cert.isNotEmpty()) {
        section("Доверие включено")
        try {
            val ca = Certificates.parse(Base64.decode(cert, Base64.NO_WRAP))
            note(ca.subjectX500Principal.name)
            note("До " + DateFormat.getDateInstance().format(ca.notAfter))
            note("SHA-256\n" + Certificates.fingerprint(ca))
        } catch (_: Exception) {
            note("Проверьте срок действия сертификата.", true)
        }
        body.gap(12)
        body.addView(design.action("Убрать доверие", false) { setTrust("") }, MATCH, WRAP)
    }
    body.gap(18)
    body.addView(
        design.action("Выбрать сертификат") { chooseFile(MainActivity.CA_FILE) },
        MATCH,
        WRAP,
    )
    note("Публичный CA в формате PEM или DER, до 64 КиБ.")
}

internal data class ChoiceRow(val key: String, val name: String, val detail: String)

internal fun MainActivity.picker(
    rows: List<ChoiceRow>,
    active: (ChoiceRow) -> Boolean,
    select: (ChoiceRow) -> Unit,
) {
    var visible = rows
    val rowHeight = dp(70)
    val empty = design.label("Совпадений нет", 15, design.dim)
    val list =
        ListView(this).apply {
            divider = null
            dividerHeight = dp(6)
            isVerticalScrollBarEnabled = true
        }
    val adapter =
        object : BaseAdapter() {
            override fun getCount() = visible.size

            override fun getItem(position: Int) = visible[position]

            override fun getItemId(position: Int) = position.toLong()

            override fun getView(position: Int, recycled: View?, parent: ViewGroup): View {
                val value = getItem(position)
                val item =
                    recycled as? LinearLayout
                        ?: row().apply {
                            minimumHeight = rowHeight
                            pad(15, 12)
                            val lines =
                                LinearLayout(this@picker).apply {
                                    orientation = LinearLayout.VERTICAL
                                    addView(design.label("", 16, design.text, true))
                                    gap(4)
                                    addView(design.label("", 13, design.dim))
                                }
                            flex(lines)
                            addView(design.icon("check", design.accent), dp(24), dp(24))
                        }
                val chosen = active(value)
                item.background = design.touch(if (chosen) design.raised else design.panel)
                val lines = item.getChildAt(0) as LinearLayout
                (lines.getChildAt(0) as TextView).text = value.name
                (lines.getChildAt(2) as TextView).text = value.detail
                item.getChildAt(1).visibility = if (chosen) View.VISIBLE else View.INVISIBLE
                item.isSelected = chosen
                item.setOnClickListener {
                    select(value)
                    notifyDataSetChanged()
                }
                item.contentDescription =
                    value.name + ", " + value.detail + if (chosen) ", выбрано" else ""
                return item
            }
        }
    list.adapter = adapter
    fun filter(input: String) {
        search = input
        visible = rows.filter { it.name.contains(input, true) || it.detail.contains(input, true) }
        empty.visibility = if (visible.isEmpty()) View.VISIBLE else View.GONE
        adapter.notifyDataSetChanged()
    }
    val input =
        design.field("Поиск").apply {
            setText(search)
            watch(::filter)
        }
    body.addView(input, MATCH, WRAP)
    body.gap(12)
    body.addView(empty, MATCH, WRAP)
    body.addView(list, LinearLayout.LayoutParams(MATCH, 0, 1f))
    filter(search)
}

internal fun MainActivity.serversPage() {
    val lookup = mutableMapOf<String, Pair<Group, Server>>()
    val rows =
        prefs.groups
            .filter { filterGroup == null || it.id == filterGroup }
            .flatMap { group ->
                group.servers.mapIndexed { i, server ->
                    val key = "${group.id}/$i"
                    lookup[key] = group to server
                    ChoiceRow(key, server.name, group.title + "   ·   " + server.protocolName)
                }
            }
    picker(rows, { row -> row.key == "${prefs.active}/${prefs.group?.selected}" }) { row ->
        val (group, server) = lookup.getValue(row.key)
        // Refresh can rotate the selected URI without replacing a live tunnel.
        val reconnect = app.session.phase != Phase.OFF && !server.sameConnection(app.session.server)
        fun choose() {
            app.save({ value ->
                value
                    .updateGroup(group.id) { current ->
                        val index = current.servers.indexOfFirst { it.uri == server.uri }
                        if (index < 0) throw Problem("Список обновился. Выберите сервер ещё раз.")
                        current.copy(selected = index)
                    }
                    .copy(active = group.id)
            }) { ok ->
                if (ok) {
                    if (reconnect && app.session.phase != Phase.OFF) TunnelService.start(this, true)
                    go(Page.HOME)
                } else if (reconnect)
                    app.proxyConsent = app.session.server?.takeIf { it.plainProxy }
            }
        }
        if (reconnect) withProxyConsent(server, ::choose) else choose()
    }
}
