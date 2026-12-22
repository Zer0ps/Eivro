package io.eivro.client

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Toast
import java.util.concurrent.Executors

internal enum class Page(val title: String, val icon: String = "") {
    HOME("VPN", "home"),
    SUBSCRIPTIONS("Подписки", "subscriptions"),
    ROUTES("Маршруты", "routes"),
    CHECK("Проверка", "diagnostics"),
    SETTINGS("Настройки"),
    IMPORT("Новое подключение"),
    SERVERS("Серверы"),
    APPS("Приложения"),
    RULES("Исключения"),
    CA("Сертификат сети"),
}

class MainActivity : Activity() {
    internal val app
        get() = application as Eivro

    internal val prefs
        get() = app.prefs

    internal lateinit var design: Design
    internal lateinit var body: LinearLayout
    internal lateinit var page: Page
    private var parentPage = Page.HOME
    private val listener = { handleChange() }
    internal var filterGroup: String? = null
    internal var draft = ""
    internal var draftCa = ""
    internal var importProblem = ""
    internal var editingCaId: String? = null
    internal var selectedApps = mutableSetOf<String>()
    internal var ruleInput = ""
    internal var diagnostic = ""
    internal var diagnosticBusy = false
    internal var installed: List<Pair<String, String>>? = null
    internal var search = ""
    internal val tasks = Executors.newSingleThreadExecutor()
    private var previousPhase: Phase? = null
    private var lastSession: SessionState? = null
    private var lastPage: Page? = null
    private var currentScroll: ScrollView? = null

    // Keep drafts across rotation without putting URLs or certificates in
    // savedInstanceState, task snapshots or shared preferences.
    private data class EditingState(
        val page: Page,
        val parentPage: Page,
        val group: String?,
        val draft: String,
        val draftCa: String,
        val editingCaId: String?,
        val apps: Set<String>,
        val rules: String,
        val search: String,
    )

    override fun onRetainNonConfigurationInstance(): Any =
        EditingState(
            page,
            parentPage,
            filterGroup,
            draft,
            draftCa,
            editingCaId,
            selectedApps.toSet(),
            ruleInput,
            search,
        )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!BuildConfig.QA) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        page = Page.HOME
        (lastNonConfigurationInstance as? EditingState)?.let { edit ->
            page = edit.page
            if (page == Page.IMPORT && app.importing) page = Page.SUBSCRIPTIONS
            parentPage = edit.parentPage
            filterGroup = edit.group
            draft = edit.draft
            draftCa = edit.draftCa
            editingCaId = edit.editingCaId
            selectedApps = edit.apps.toMutableSet()
            ruleInput = edit.rules
            search = edit.search
        }
        if (Build.VERSION.SDK_INT >= 33) {
            onBackInvokedDispatcher.registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT,
            ) {
                back()
            }
        }
        render()
    }

    override fun onStart() {
        super.onStart()
        app.refreshVpnPolicy?.invoke()
        app.listen(listener)
        handleChange()
    }

    override fun onStop() {
        app.remove(listener)
        super.onStop()
    }

    override fun onDestroy() {
        tasks.shutdownNow()
        super.onDestroy()
    }

    // API 33+ registers the platform OnBackInvokedCallback in onCreate.
    @android.annotation.SuppressLint("GestureBackNavigation")
    @Deprecated("Compatibility for Android 10–12")
    override fun onBackPressed() = back()

    internal fun back() {
        when (page) {
            Page.HOME -> moveTaskToBack(true)
            Page.CA -> go(if (editingCaId == null) Page.IMPORT else Page.SUBSCRIPTIONS)
            Page.SERVERS,
            Page.IMPORT -> go(parentPage)
            Page.APPS,
            Page.RULES -> go(Page.ROUTES)
            else -> go(Page.HOME)
        }
    }

    internal fun go(next: Page, group: String? = null) {
        if (page == Page.IMPORT && next != Page.CA) {
            draft = ""
            draftCa = ""
            importProblem = ""
        }
        if (next == Page.IMPORT || next == Page.SERVERS) {
            if (page != Page.CA) parentPage = if (page == Page.SUBSCRIPTIONS) page else Page.HOME
            filterGroup = group
        }
        if (next == Page.APPS) selectedApps = prefs.excluded.toMutableSet()
        if (next == Page.RULES) ruleInput = prefs.bypass.joinToString("\n")
        search = ""
        getSystemService(InputMethodManager::class.java)
            .hideSoftInputFromWindow(window.decorView.windowToken, 0)
        page = next
        render()
        if (!prefs.reducedMotion && android.animation.ValueAnimator.areAnimatorsEnabled()) {
            body.alpha = .55f
            body.animate().alpha(1f).setDuration(155).start()
        }
    }

    internal fun showError(message: String) {
        if (isFinishing || isDestroyed) return
        Toast.makeText(this, message, Toast.LENGTH_LONG).show()
    }

    private fun handleChange() {
        if (isFinishing || isDestroyed) return
        val policyChanged = app.session.lockdown != lastSession?.lockdown
        if (lastSession !== app.session) {
            diagnostic = ""
            lastSession = app.session
        }
        if (app.toast.isNotEmpty()) {
            if (page == Page.IMPORT) {
                importProblem = app.toast
                render()
            } else showError(app.toast)
            app.toast = ""
        }
        // Background updates must not reset text selection or the keyboard.
        if (
            page !in
                listOf(Page.IMPORT, Page.CA, Page.RULES, Page.APPS, Page.SERVERS, Page.ROUTES) ||
                !app.loaded ||
                (page == Page.ROUTES && policyChanged)
        )
            render()
        app.checkOnLaunch()
    }

    private fun isDark() =
        when (prefs.theme) {
            "dark" -> true
            "light" -> false
            else ->
                resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK ==
                    Configuration.UI_MODE_NIGHT_YES
        }

    internal fun render() {
        if (isDestroyed || isFinishing) return
        val position = if (lastPage == page) currentScroll?.scrollY ?: 0 else 0
        currentScroll = null
        lastPage = page
        if (!::design.isInitialized || design.dark != isDark()) design = Design(this, isDark())
        val d = design
        val root =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(d.bg)
            }
        if (Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            root.setOnApplyWindowInsetsListener { view, insets ->
                val bars =
                    insets.getInsets(
                        WindowInsets.Type.systemBars() or
                            WindowInsets.Type.displayCutout() or
                            WindowInsets.Type.ime(),
                    )
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        }
        val main = page.icon.isNotEmpty()
        val top =
            row().apply {
                pad(14, 6)
                if (page == Page.HOME) {
                    val brand =
                        row().apply {
                            pad(8, 0)
                            addView(d.icon("logo", d.accent), dp(26), dp(26))
                            addView(d.label("eivro", 24, d.text, true).apply { pad(9, 0) })
                        }
                    flex(brand)
                } else {
                    if (!main) addView(d.control("back", "Назад", ::back), dp(46), dp(46))
                    flex(
                        d.label(page.title, if (main) 24 else 20, d.text, true).apply {
                            if (main) pad(8, 0)
                            isAccessibilityHeading = true
                        },
                    )
                }
                if (main && app.loaded) {
                    if (page == Page.SUBSCRIPTIONS) {
                        addView(
                            d.control("add", "Добавить подписку") { go(Page.IMPORT) },
                            dp(48),
                            dp(48),
                        )
                    } else {
                        addView(
                            d.control("settings", "Настройки") { go(Page.SETTINGS) },
                            dp(48),
                            dp(48),
                        )
                    }
                }
            }
        root.addView(top, MATCH, WRAP)
        val holder = FrameLayout(this)
        root.addView(holder, LinearLayout.LayoutParams(MATCH, 0, 1f))
        val content = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val width = if (resources.configuration.screenWidthDp > 600) dp(600) else MATCH
        holder.addView(content, FrameLayout.LayoutParams(width, MATCH, Gravity.CENTER_HORIZONTAL))
        if (page == Page.SERVERS || page == Page.APPS) {
            body = content
        } else {
            val scroll =
                ScrollView(this).apply {
                    isFillViewport = true
                    isVerticalScrollBarEnabled = false
                }
            content.addView(scroll, LinearLayout.LayoutParams(MATCH, 0, 1f))
            currentScroll = scroll
            body = scroll.column()
        }
        body.pad(22, 12)
        with(d) {
            when {
                app.storageFailure ->
                    body.addView(
                        label(
                            "Хранилище недоступно. Разблокируйте устройство и откройте Eivro снова.",
                            16,
                            caution,
                        ),
                    )
                !app.loaded -> body.addView(label("Открываем профили…", 15, dim))
                page == Page.HOME -> homePage(content)
                page == Page.SUBSCRIPTIONS -> subscriptionsPage()
                page == Page.IMPORT -> importPage()
                page == Page.SERVERS -> serversPage()
                page == Page.ROUTES -> routesPage()
                page == Page.APPS -> appsPage()
                page == Page.RULES -> rulesPage()
                page == Page.CHECK -> checkPage()
                page == Page.SETTINGS -> settingsPage()
                page == Page.CA -> caPage()
            }
        }
        if (main && app.loaded) root.addView(navigation(), MATCH, WRAP)
        setContentView(root)
        if (position > 0)
            currentScroll?.let { scroll -> scroll.post { scroll.scrollTo(0, position) } }
        if (Build.VERSION.SDK_INT >= 30) {
            val flags =
                WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                    WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
            window.insetsController?.setSystemBarsAppearance(if (d.dark) 0 else flags, flags)
        }
        previousPhase = app.session.phase
    }

    private fun navigation() =
        row().apply {
            pad(6, 7)
            for (destination in Page.entries.filter { it.icon.isNotEmpty() }) {
                val current = destination == page
                val compact =
                    resources.configuration.screenWidthDp / resources.configuration.fontScale < 340
                val text =
                    if (compact)
                        when (destination) {
                            Page.SUBSCRIPTIONS -> "Список"
                            Page.ROUTES -> "Сеть"
                            Page.CHECK -> "Тест"
                            else -> destination.title
                        }
                    else destination.title
                val color = if (current) design.accent else design.dim
                val tab =
                    LinearLayout(this@MainActivity).apply {
                        orientation = LinearLayout.VERTICAL
                        gravity = Gravity.CENTER
                        pad(1, 8)
                        background =
                            design.touch(if (current) design.raised else Color.TRANSPARENT, 16)
                        isSelected = current
                        isFocusable = true
                        contentDescription = destination.title
                        addView(design.icon(destination.icon, color), dp(24), dp(24))
                        gap(4)
                        addView(
                            design.label(text, 12, color, current).apply {
                                gravity = Gravity.CENTER
                                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO
                            },
                        )
                        setOnClickListener { if (!current) go(destination) }
                    }
                flex(tab)
            }
        }

    private fun homePage(container: LinearLayout) =
        with(body) {
            val session = app.session
            val on = session.phase == Phase.ON
            val idle = session.phase == Phase.OFF
            val managed = session.alwaysOn && !idle
            val pendingChange = on && session.server?.sameConnection(prefs.server) == false
            val empty = prefs.server == null
            val title =
                when (session.phase) {
                    Phase.ON -> "Подключено"
                    Phase.STARTING -> "Подключение…"
                    Phase.OFF -> if (empty) "Добавьте сервер" else "Не подключено"
                    Phase.WAITING -> "Ждём сеть"
                    Phase.STOPPING -> "Отключение…"
                }
            space(.8f)
            val compact =
                resources.configuration.screenHeightDp < 675 ||
                    resources.configuration.fontScale > 1.4f
            val size =
                when {
                    compact && (session.message.isNotBlank() || managed || empty) -> 62
                    compact -> 90
                    else -> 176
                }
            val mark = PowerMark(this@MainActivity, design, on)
            addView(
                mark,
                LinearLayout.LayoutParams(dp(size), dp(size)).apply {
                    gravity = Gravity.CENTER_HORIZONTAL
                },
            )
            if (
                !prefs.reducedMotion &&
                    previousPhase != null &&
                    previousPhase != session.phase &&
                    (idle || on)
            )
                mark.pulse()
            gap(if (compact) 4 else 10)
            addView(
                design.label(title, if (compact) 25 else 29, design.text, true).apply {
                    gravity = Gravity.CENTER
                    accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
                },
                MATCH,
                WRAP,
            )
            gap(if (compact) 5 else 10)
            val note =
                when {
                    session.message.isNotBlank() -> session.message
                    app.importing -> "Проверяем подписку…"
                    empty -> "Импортируйте ссылку или файл провайдера."
                    pendingChange -> "Подписка обновлена. Выберите сервер, чтобы переподключиться."
                    managed -> "Постоянным VPN управляет Android."
                    else -> ""
                }
            if (note.isNotEmpty())
                addView(
                    design
                        .label(
                            note,
                            15,
                            if (session.message.isNotBlank()) design.caution else design.dim,
                        )
                        .apply { gravity = Gravity.CENTER },
                    MATCH,
                    WRAP,
                )
            space(1.1f)
            gap(if (compact) 10 else 26)
            val server = if (pendingChange) session.server else prefs.server
            if (server != null) {
                val group = prefs.group
                addView(
                    design.item(
                        server.name,
                        if (group == null || group.source.isEmpty() && group.title == "Вручную")
                            server.protocolName
                        else group.title + "  ·  " + server.protocolName,
                        "down",
                        compactLabels = true,
                    ) {
                        go(Page.SERVERS)
                    },
                    MATCH,
                    WRAP,
                )
            }
            val cta =
                when {
                    managed -> "Настройки VPN в Android"
                    !idle && !on -> "Отменить"
                    on -> "Отключить"
                    empty -> "Добавить подключение"
                    else -> "Подключиться"
                }
            val action =
                design.action(cta) {
                    when {
                        managed -> openSystemVpn()
                        !idle -> TunnelService.stop(this@MainActivity)
                        empty -> go(Page.IMPORT)
                        else -> requestVpn()
                    }
                }
            action.isEnabled = session.phase != Phase.STOPPING
            if (!action.isEnabled) action.alpha = .5f
            mark.isEnabled = action.isEnabled
            mark.contentDescription = cta
            mark.isFocusable = true
            mark.setOnClickListener { if (action.isEnabled) action.performClick() }
            // The status and server can scroll in landscape or with large text.
            // The single stop/cancel control stays above system navigation.
            val footer =
                LinearLayout(this@MainActivity).apply {
                    orientation = LinearLayout.VERTICAL
                    pad(22, 0)
                    addView(action, MATCH, WRAP)
                    gap(if (compact) 8 else 16)
                }
            container.addView(footer, MATCH, WRAP)
            if (prefs.excluded.isNotEmpty() || prefs.bypass.isNotEmpty()) {
                addView(
                    design
                        .label(
                            if (session.lockdown) "Исключения приостановлены"
                            else "Исключений: " + (prefs.excluded.size + prefs.bypass.size),
                            13,
                            design.dim,
                        )
                        .apply {
                            gravity = Gravity.CENTER
                            minHeight = dp(44)
                            setOnClickListener { go(Page.ROUTES) }
                        },
                    MATCH,
                    WRAP,
                )
            }
        }

    private fun requestVpn() {
        val intent = VpnService.prepare(this)
        if (intent != null) startActivityForResult(intent, VPN_PERMISSION) else startVpn()
    }

    private fun startVpn() {
        try {
            TunnelService.start(this)
            val prompts = getSharedPreferences("permission-prompts", MODE_PRIVATE)
            if (
                Build.VERSION.SDK_INT >= 33 &&
                    !prompts.getBoolean("asked", false) &&
                    checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
                        PackageManager.PERMISSION_GRANTED
            ) {
                prompts.edit().putBoolean("asked", true).apply()
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 22)
            }
        } catch (_: Exception) {
            showError("Не удалось запустить VPN. Откройте настройки системы.")
        }
    }

    @Deprecated("Platform result contract")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == VPN_PERMISSION) {
            if (resultCode == RESULT_OK) startVpn() else showError("Разрешение VPN отменено.")
        } else if (resultCode == RESULT_OK) {
            data?.data?.let { receiveFile(requestCode, it) }
        }
    }

    internal fun chooseFile(code: Int) {
        startActivityForResult(
            Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
            },
            code,
        )
    }

    internal fun confirm(title: String, explanation: String, action: String, accepted: () -> Unit) {
        AlertDialog.Builder(
                this,
                if (design.dark) android.R.style.Theme_Material_Dialog_Alert
                else android.R.style.Theme_Material_Light_Dialog_Alert,
            )
            .setTitle(title)
            .setMessage(explanation)
            .setNegativeButton("Отмена", null)
            .setPositiveButton(action) { _, _ -> accepted() }
            .show()
    }

    companion object {
        const val FILE = 30
        const val CA_FILE = 31
        private const val VPN_PERMISSION = 20
    }
}
