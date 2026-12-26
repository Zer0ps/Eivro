mod connection;
mod design;
mod desktop;
mod diagnostics;
mod dialogs;
mod effects;
mod navigation;
mod rules;
mod settings;
mod shutdown;
mod subscriptions;
mod trust;
use self::rules::Editor;
use eframe::egui::{self, Align2, Color32, FontId, RichText, Stroke, Vec2};
use eivro::{
    catalog::{self, Document, UpdatePolicy},
    config::{ConnectRequest, Mode},
    process::{self, Event, Session},
    storage::{self, Settings, Theme},
};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        mpsc::{self, Receiver},
    },
};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Page {
    #[default]
    Connection,
    Subscriptions,
    Routes,
    Diagnostics,
    Information,
    Settings,
}

#[derive(Default)]
struct ConnectionAttempt {
    started: Option<std::time::Instant>,
    stages: Vec<String>,
    failure: Option<String>,
}

impl ConnectionAttempt {
    fn begin(&mut self, mode: Mode, uri: &str) {
        self.started = Some(std::time::Instant::now());
        self.stages.clear();
        self.failure = None;
        let mode = match mode {
            Mode::Tun => "TUN",
            Mode::Proxy => "Прокси",
            Mode::Local => "Локально",
        };
        self.describe_profile(mode, uri);
        self.record("Начало подключения");
    }

    fn describe_profile(&mut self, mode: &str, uri: &str) {
        if let Ok(p) = eivro::import::parse_uri(uri) {
            let engine = match p.engine {
                eivro::import::EngineKind::Xray => "Xray + sing-box",
                eivro::import::EngineKind::SingBox => "sing-box",
            };
            self.stages
                .push(format!("{mode} · {} · {engine}", p.protocol.to_uppercase()));
            let (network, tls) = match p.engine {
                eivro::import::EngineKind::Xray => {
                    let stream = &p.outbound["streamSettings"];
                    (stream["network"].as_str(), &stream["tlsSettings"])
                }
                eivro::import::EngineKind::SingBox => {
                    (p.outbound["transport"]["type"].as_str(), &p.outbound["tls"])
                }
            };
            // Only report known settings, never header contents, paths or names.
            let transport = match network {
                Some("ws") if tls["alpn"][0] == "http/1.1" => "WebSocket · ALPN http/1.1",
                Some("ws") => "WebSocket",
                Some("xhttp") => "XHTTP",
                Some("grpc") => "gRPC",
                Some("httpupgrade") => "HTTPUpgrade",
                _ => return,
            };
            self.stages.push(transport.to_owned());
        }
    }

    fn record(&mut self, stage: &'static str) {
        if let Some(start) = self.started
            && self.stages.len() < 10
        {
            self.stages.push(format!(
                "{} мс · {}",
                start.elapsed().as_millis(),
                stage.trim_end_matches('…')
            ));
        }
    }

    fn fail(&mut self, error: &str) {
        self.record("Сбой");
        self.failure = Some(error.to_owned());
    }
}

pub struct App {
    page: Page,
    sidebar_open: bool,
    navigation_overlay: bool,
    navigation_button: Option<egui::Id>,
    modal_was_open: bool,
    modal_return_focus: Option<egui::Id>,
    server_filter: String,
    catalog_open: bool,
    catalog_focus: Option<u64>,
    network_links: Vec<eivro::network::Interface>,
    network_result: Option<Receiver<Vec<eivro::network::Interface>>>,
    #[cfg(target_os = "linux")]
    network_monitor: Option<eivro::network::Monitor>,
    network_monitor_failed: bool,
    network_due: Option<std::time::Instant>,
    network_initialized: bool,
    settings: Settings,
    separate_connections: bool,
    diagnostics: diagnostics::State,
    path: Option<PathBuf>,
    session: Option<Session>,
    // Volatile only. A subscription may silently rotate the URI under the same name.
    proxy_consent: Option<String>,
    proxy_prompt: Option<(String, Option<u64>)>,
    events: Option<Receiver<Event>>,
    running: bool,
    address_only: bool,
    connection_effect: effects::ConnectionEffect,
    phase: &'static str,
    attempt: ConnectionAttempt,
    helper_ready: bool,
    install_result: Option<Receiver<eivro::Result<()>>>,
    stopping: bool,
    error: Option<String>,
    import_open: bool,
    import_text: String,
    import_reveal: bool,
    import_ca: Option<eivro::trust::SourceCa>,
    file_picker: Option<Receiver<Option<PathBuf>>>,
    trust_dialog: Option<trust::TrustDialog>,
    import_result: Option<Receiver<eivro::Result<Document>>>,
    appearance: bool,
    delete_server: bool,
    subscriptions_open: bool,
    delete_subscription: Option<u64>,
    rename_subscription: Option<(u64, String)>,
    import_target: Option<u64>,
    startup_refresh: std::collections::HashSet<u64>,
    startup_import: bool,
    deferred_refreshes: std::collections::BTreeMap<u64, Document>,
    retry_after: std::collections::HashMap<u64, u64>,
    refresh_errors: std::collections::HashMap<u64, String>,
    want_connected: bool,
    reconnect_pending: bool,
    tun: Arc<eivro::tun::Controller>,
    editor: Option<Editor>,
    desktop: Option<eivro::desktop::Desktop>,
    tray_online: bool,
    window_hiding: bool,
    hidden: bool,
    quitting: bool,
    #[cfg(target_os = "linux")]
    exit_ready: bool,
    #[cfg(target_os = "linux")]
    exit_result: Option<Receiver<eivro::Result<()>>>,
    #[cfg(target_os = "linux")]
    exit_error: Option<String>,
    background_start: bool,
    recovery: eivro::recovery::Recovery,
    network_seen: bool,
    monitor_unavailable: bool,
    autostart: bool,
    instance: Option<crate::instance::Instance>,
    guard_session: bool,
    #[cfg(windows)]
    native_theme: Option<Theme>,
}

#[derive(Clone, Copy)]
struct Palette {
    bg: Color32,
    card: Color32,
    raised: Color32,
    line: Color32,
    text: Color32,
    muted: Color32,
    accent: Color32,
    soft: Color32,
    error: Color32,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        instance: crate::instance::Instance,
        window_hiding: bool,
    ) -> Self {
        let mut app = Self::load_model(
            storage::prepare_config(),
            eivro::system_proxy::recover_stale,
        );
        let mut style = (*cc.egui_ctx.style()).clone();
        style.spacing.item_spacing = Vec2::new(10.0, 8.0);
        style.spacing.button_padding = Vec2::new(14.0, 8.0);
        style.spacing.interact_size.y = 32.0;
        style.spacing.scroll = egui::style::ScrollStyle::solid();
        style.spacing.window_margin = egui::Margin::symmetric(18, 10);
        style
            .text_styles
            .insert(egui::TextStyle::Body, FontId::proportional(14.0));
        style
            .text_styles
            .insert(egui::TextStyle::Button, FontId::proportional(14.0));
        style
            .text_styles
            .insert(egui::TextStyle::Small, FontId::proportional(12.0));
        style.text_styles.insert(
            egui::TextStyle::Heading,
            FontId::new(24.0, egui::FontFamily::Name("display".into())),
        );
        style.animation_time = 0.0;
        cc.egui_ctx.set_style(style);
        #[cfg(windows)]
        if cc
            .wgpu_render_state
            .as_ref()
            .is_some_and(|gpu| gpu.adapter.get_info().device_type == eframe::wgpu::DeviceType::Cpu)
        {
            design::use_immediate_hover(&cc.egui_ctx);
        }
        crate::emoji::install(&cc.egui_ctx);
        app.window_hiding = window_hiding;
        #[cfg(feature = "qa")]
        if std::env::var("EIVRO_QA_FIXTURE").as_deref() == Ok("1") {
            app.network_links = vec![eivro::network::Interface {
                name: "tun0".into(),
                index: 77,
                up: true,
                dns: vec!["10.50.0.53".parse().unwrap()],
            }];
            app.network_initialized = true;
        }

        #[cfg(feature = "qa")]
        if let Some(zoom) = std::env::var("EIVRO_QA_ZOOM")
            .ok()
            .and_then(|s| s.parse::<f32>().ok())
        {
            cc.egui_ctx.set_zoom_factor(zoom.clamp(1.0, 2.0));
        }

        instance.set_context(cc.egui_ctx.clone());
        app.instance = Some(instance);
        let ctx = cc.egui_ctx.clone();
        app.desktop = Some(eivro::desktop::Desktop::start(Arc::new(move || {
            ctx.request_repaint()
        })));
        #[cfg(windows)]
        if app
            .desktop
            .as_ref()
            .is_some_and(|desktop| desktop.bind_main_window(cc).is_err())
        {
            app.error = Some("Не удалось зарегистрировать завершение сеанса Windows.".into());
        }
        app.background_start = std::env::args().any(|s| s == "--background");
        if let Err(error) = eivro::desktop::migrate_autostart() {
            app.error.get_or_insert(error);
        }
        #[cfg(unix)]
        {
            app.autostart = eivro::desktop::autostart_path().is_ok_and(|p| p.is_file());
        }
        #[cfg(windows)]
        {
            app.autostart = eivro::desktop::autostart_enabled();
        }
        if app.settings.autoconnect && app.settings.selected_profile().is_some() {
            app.want_connected = true;
            app.recovery.schedule(std::time::Instant::now());
        }
        #[cfg(feature = "qa")]
        match std::env::var("EIVRO_QA_PAGE").as_deref() {
            Ok(
                page @ ("diagnostics"
                | "diagnostics-error"
                | "diagnostics-clean"
                | "diagnostics-online"
                | "diagnostics-partial"
                | "information"),
            ) => {
                app.page = Page::Diagnostics;
                app.diagnostics.fixture(page, &app.settings);
                if page == "information" {
                    app.page = Page::Information;
                    app.diagnostics.open_technical();
                }
            }
            #[cfg(target_os = "linux")]
            Ok("exit-error") => {
                app.page = Page::Settings;
                app.exit_error = Some("Не удалось сохранить счётчики DNS.".into());
            }
            Ok(page @ ("ru-services" | "ru-all" | "ru-browse")) => {
                let mut editor = Editor::new(&app.settings);
                editor.preview_preset(page != "ru-services", page == "ru-browse");
                app.editor = Some(editor);
            }
            Ok("rules") => app.editor = Some(Editor::new(&app.settings)),
            Ok("rules-selected") => {
                let mut editor = Editor::new(&app.settings);
                editor.preview_selection();
                app.editor = Some(editor);
            }
            Ok("rules-add") => {
                let mut editor = Editor::new(&app.settings);
                editor.open_add(false);
                app.editor = Some(editor);
            }
            Ok("rules-application") => {
                let mut editor = Editor::new(&app.settings);
                editor.open_add(true);
                app.editor = Some(editor);
            }
            Ok("appearance") => app.appearance = true,
            Ok("rename") => {
                app.rename_subscription = app.settings.current().map(|s| (s.id, s.name.clone()))
            }
            Ok("delete") => app.delete_server = true,
            Ok("import") => app.import_open = true,
            Ok("catalog") => app.catalog_open = true,
            Ok("sidebar-hidden") => app.sidebar_open = false,
            Ok("network") | Ok("network-edit") => {
                let mut editor = Editor::new(&app.settings);
                editor
                    .open_network(std::env::var("EIVRO_QA_PAGE").as_deref() == Ok("network-edit"));
                app.editor = Some(editor);
            }
            _ => {}
        }
        #[cfg(feature = "qa")]
        if app.editor.is_some() {
            app.page = Page::Routes;
        }
        #[cfg(feature = "qa")]
        if std::env::var("EIVRO_QA_CONNECTED").as_deref() == Ok("1") {
            // Visual fixture only: no session or network operation is started.
            app.running = true;
            app.address_only = std::env::var("EIVRO_QA_ADDRESS_ONLY").as_deref() == Ok("1");
            app.want_connected = true;
            app.helper_ready = true;
            app.settings.mode = Mode::Tun;
        }
        #[cfg(feature = "qa")]
        if std::env::var("EIVRO_QA_FIXTURE").as_deref() == Ok("1")
            && std::env::var("EIVRO_QA_CONNECTION_EFFECT").as_deref() == Ok("1")
        {
            app.running = false;
            app.want_connected = false;
        }
        app
    }

    fn load_model(
        path: eivro::Result<PathBuf>,
        recover_proxy: impl FnOnce() -> eivro::Result<()>,
    ) -> Self {
        let loaded = path
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|p| storage::load(p));
        // Proxy recovery is independent of configuration validity: a damaged
        // settings file must not leave a crashed session's proxy enabled.
        let recovery_error = recover_proxy().err();
        let error = loaded.as_ref().err().cloned().or(recovery_error);
        let writable = error.is_none();
        Self::model(
            loaded.unwrap_or_default(),
            if writable { path.ok() } else { None },
            error,
        )
    }

    fn separate_connections(settings: &Settings) -> bool {
        settings
            .selected_profile()
            .is_some_and(|p| eivro::import::parse_uri(&p.uri).is_ok_and(|v| v.separate_connections))
    }

    fn model(settings: Settings, path: Option<PathBuf>, error: Option<String>) -> Self {
        let startup_refresh = if path.is_some() {
            startup_refreshes(&settings, catalog::now())
        } else {
            Default::default()
        };
        Self {
            page: Page::Connection,
            sidebar_open: true,
            navigation_overlay: false,
            navigation_button: None,
            modal_was_open: false,
            modal_return_focus: None,
            server_filter: String::new(),
            catalog_open: false,
            catalog_focus: None,
            network_links: Vec::new(),
            network_result: None,
            #[cfg(target_os = "linux")]
            network_monitor: None,
            network_monitor_failed: false,
            network_due: None,
            network_initialized: false,
            separate_connections: Self::separate_connections(&settings),
            settings,
            diagnostics: diagnostics::State::default(),
            path,
            session: None,
            proxy_consent: None,
            proxy_prompt: None,
            events: None,
            running: false,
            address_only: false,
            connection_effect: effects::ConnectionEffect::default(),
            phase: "Подключение…",
            attempt: ConnectionAttempt::default(),
            helper_ready: process::helper_compatible(),
            install_result: None,
            stopping: false,
            error,
            import_open: false,
            import_text: String::new(),
            import_reveal: false,
            import_ca: None,
            file_picker: None,
            trust_dialog: None,
            import_result: None,
            appearance: false,
            delete_server: false,
            subscriptions_open: cfg!(feature = "qa")
                && std::env::var("EIVRO_QA_PAGE").as_deref() == Ok("subscriptions"),
            delete_subscription: None,
            rename_subscription: None,
            import_target: None,
            startup_refresh,
            startup_import: false,
            deferred_refreshes: Default::default(),
            retry_after: Default::default(),
            refresh_errors: Default::default(),
            want_connected: false,
            reconnect_pending: false,
            tun: Arc::new(eivro::tun::Controller::default()),
            editor: None,
            desktop: None,
            tray_online: false,
            window_hiding: true,
            hidden: false,
            quitting: false,
            #[cfg(target_os = "linux")]
            exit_ready: false,
            #[cfg(target_os = "linux")]
            exit_result: None,
            #[cfg(target_os = "linux")]
            exit_error: None,
            background_start: false,
            recovery: Default::default(),
            network_seen: false,
            monitor_unavailable: false,
            autostart: false,
            instance: None,
            guard_session: false,
            #[cfg(windows)]
            native_theme: None,
        }
    }

    fn handle_close(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested())
            && !self.quitting
            && self.settings.close_to_tray
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if self.tray_online && self.window_hiding {
                self.hidden = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            } else if !self.window_hiding {
                self.error = Some("Для скрытия окна в трей нужен XWayland. Для выхода используйте «Завершить Eivro» в настройках.".into());
            } else {
                self.error = Some(
                    "Трей недоступен. Для выхода используйте «Завершить Eivro» в настройках."
                        .into(),
                );
            }
        } else {
            #[cfg(target_os = "linux")]
            if ctx.input(|i| i.viewport().close_requested()) && !self.exit_ready {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.request_quit(ctx);
            }
        }
    }

    fn receive(&mut self, ctx: &egui::Context) {
        #[cfg(target_os = "linux")]
        let check = eivro::domain_dns::check_ranges;
        #[cfg(not(target_os = "linux"))]
        let check = || Ok(());
        self.receive_checked(ctx, check);
    }

    fn receive_checked(&mut self, ctx: &egui::Context, check: impl FnOnce() -> eivro::Result<()>) {
        if let Some(result) = self.install_result.as_ref().and_then(|r| r.try_recv().ok()) {
            self.install_result = None;
            self.helper_ready = process::helper_compatible();
            self.error = result.err();
        }
        let mut done = false;
        if let Some(rx) = &self.events {
            while let Ok(event) = rx.try_recv() {
                match event {
                    Event::Running | Event::AddressOnly => {
                        if !self.stopping {
                            self.address_only = matches!(event, Event::AddressOnly);
                            self.running = true;
                            self.attempt.record("Соединение установлено");
                            self.guard_session =
                                self.settings.kill_switch && self.settings.mode == Mode::Tun;
                            self.recovery.cancel();
                        }
                    }
                    Event::Progress(phase) => {
                        self.phase = phase;
                        self.attempt.record(phase);
                    }
                    Event::Stopped => done = true,
                    Event::Failed(e) => {
                        done = true;
                        self.error = Some(e.clone());
                        #[cfg(target_os = "linux")]
                        if self.tun.authorization_denied() || e == eivro::tun::AUTHORIZATION_DENIED
                        {
                            self.want_connected = false;
                            self.recovery.cancel();
                            self.error = None;
                            continue;
                        }
                        #[cfg(target_os = "macos")]
                        if e == eivro::tun::AUTHORIZATION_DENIED
                            || e == eivro::tun::AUTHORIZATION_FAILED
                        {
                            self.want_connected = false;
                            self.recovery.cancel();
                            if e == eivro::tun::AUTHORIZATION_DENIED {
                                self.error = None;
                            }
                            continue;
                        }
                        self.attempt.fail(&e);
                        let was_connected =
                            self.running || self.recovery.recovering || self.guard_session;
                        let protected =
                            self.settings.kill_switch && self.settings.mode == Mode::Tun;
                        if self.want_connected && was_connected {
                            if self.settings.reconnect {
                                self.recovery.recovering = true;
                                if !self.recovery.failed(std::time::Instant::now()) && !protected {
                                    self.want_connected = false;
                                }
                            } else if protected {
                                self.recovery.recovering = true;
                                self.recovery.exhausted = true;
                                self.recovery.due = None;
                            } else {
                                self.want_connected = false;
                            }
                        } else {
                            self.want_connected = false;
                        }
                    }
                }
            }
        }
        if done {
            self.events = None;
            self.session = None;
            self.running = false;
            self.address_only = false;
            self.stopping = false;
            self.reconnect_pending = false;
            if (!self.want_connected || self.settings.mode != Mode::Tun)
                && let Err(e) = self.tun.release()
            {
                self.error = Some(e);
                self.want_connected = false;
            }
            if !self.want_connected {
                self.proxy_consent = None;
                self.guard_session = false;
            }
            if self.want_connected && !self.recovery.recovering {
                self.start_connection(ctx);
            }
        }
        let result = self
            .import_result
            .as_ref()
            .and_then(|rx| match rx.try_recv() {
                Ok(r) => Some(r),
                Err(mpsc::TryRecvError::Disconnected) => Some(Err("Обновление прервано.".into())),
                Err(_) => None,
            });
        if let Some(result) = result {
            self.import_result = None;
            let target = self.import_target.take();
            let startup = std::mem::take(&mut self.startup_import);
            self.apply_import(result, target, startup, check);
        } else if self.import_result.is_none() {
            let active = self.active_subscription();
            if let Some(id) = self
                .deferred_refreshes
                .keys()
                .copied()
                .find(|id| Some(*id) != active)
                && let Some(document) = self.deferred_refreshes.remove(&id)
            {
                if self.settings.subscriptions.iter().any(|sub| sub.id == id) {
                    self.apply_import(Ok(document), Some(id), false, check);
                }
                if !self.deferred_refreshes.is_empty() {
                    ctx.request_repaint();
                }
            }
        }
    }

    fn active_subscription(&self) -> Option<u64> {
        self.settings
            .current()
            .filter(|_| self.session.is_some() || self.running)
            .map(|sub| sub.id)
    }

    fn apply_import(
        &mut self,
        result: eivro::Result<Document>,
        target: Option<u64>,
        startup: bool,
        check: impl FnOnce() -> eivro::Result<()>,
    ) {
        let previous = self
            .settings
            .selected_profile()
            .map(catalog::effective_connection);
        let only_unavailable = result
            .as_ref()
            .is_ok_and(|doc| doc.profiles.is_empty() && !doc.unavailable.is_empty());
        match result.and_then(|doc| {
            let deferred = target
                .filter(|id| startup && self.active_subscription() == Some(*id))
                .map(|id| (id, doc.clone()));
            let refreshed = target.or_else(|| {
                let source = doc.source.as_ref()?;
                self.settings
                    .subscriptions
                    .iter()
                    .find(|sub| sub.source.as_ref() == Some(source))
                    .map(|sub| sub.id)
            });
            let mut next = self.settings.clone();
            let trusted_source = if target.is_none() && self.import_ca.is_some() {
                Some(doc.source.clone().ok_or("Проверьте адрес подписки.")?)
            } else {
                None
            };
            next.apply_document(target, doc)?;
            if let (Some(source), Some(ca)) = (trusted_source, &self.import_ca) {
                let sub = next
                    .subscriptions
                    .iter_mut()
                    .find(|sub| sub.source.as_ref() == Some(&source))
                    .ok_or("Подписка отсутствует.")?;
                sub.additional_ca = Some(ca.clone());
            }
            if let Some((id, document)) = deferred
                && previous != next.selected_profile().map(catalog::effective_connection)
            {
                // Keep the displayed selection and the running tunnel in sync.
                self.deferred_refreshes.insert(id, document);
                return Ok(false);
            }
            self.path.as_deref().ok_or(
                "Сохранение отключено: сначала исправьте файл настроек. Обновление не применено.",
            )?;
            self.save_settings_checked(next, check)?;
            if let Some(id) = refreshed {
                self.startup_refresh.remove(&id);
                self.deferred_refreshes.remove(&id);
            }
            Ok(true)
        }) {
            Ok(saved) => {
                if let Some(id) = target {
                    self.retry_after.remove(&id);
                    self.refresh_errors.remove(&id);
                } else {
                    self.import_text.clear();
                    self.import_ca = None;
                    self.import_open = false;
                    self.import_reveal = false;
                    if only_unavailable {
                        self.page = Page::Subscriptions;
                    }
                }
                if saved
                    && previous
                        != self
                            .settings
                            .selected_profile()
                            .map(catalog::effective_connection)
                {
                    self.apply_saved_connection();
                }
            }
            Err(e) => {
                if let Some(id) = target {
                    self.retry_after.insert(id, catalog::now() + 300);
                    self.refresh_errors.insert(id, e);
                } else {
                    self.error = Some(e);
                }
            }
        }
    }
    fn start_job(&mut self, input: String, target: Option<u64>, ctx: &egui::Context) {
        let ca = match target {
            Some(id) => self
                .settings
                .subscriptions
                .iter()
                .find(|sub| sub.id == id)
                .and_then(|sub| sub.additional_ca.clone()),
            None => self.import_ca.clone(),
        };
        self.import_job(target, ctx, move || {
            catalog::read_input_with_ca(&input, ca.as_ref())
        });
    }

    fn import_job(
        &mut self,
        target: Option<u64>,
        ctx: &egui::Context,
        job: impl FnOnce() -> eivro::Result<Document> + Send + 'static,
    ) {
        if self.import_result.is_some() {
            return;
        }
        if let Some(id) = target {
            self.startup_refresh.remove(&id);
        }
        let (tx, rx) = mpsc::channel();
        self.import_result = Some(rx);
        self.import_target = target;
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = job();
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }
    fn auto_refresh(&mut self, ctx: &egui::Context) {
        if self.quitting
            || self.path.is_none()
            || self.import_result.is_some()
            || self.import_open
            || self.trust_dialog.is_some()
            || self.recovery.offline
            || self.recovery.sleeping
        {
            return;
        }
        let now = catalog::now();
        if let Some((due, sub, startup)) = self.next_refresh(now) {
            if due <= now {
                self.start_job(
                    sub.source
                        .clone()
                        .expect("scheduled subscriptions have a URL"),
                    Some(sub.id),
                    ctx,
                );
                self.startup_import = startup;
            } else {
                ctx.request_repaint_after(std::time::Duration::from_secs((due - now).min(3600)));
            }
        }
    }

    fn next_refresh(&self, now: u64) -> Option<(u64, &catalog::Subscription, bool)> {
        self.settings
            .subscriptions
            .iter()
            .filter_map(|sub| {
                if self.deferred_refreshes.contains_key(&sub.id) {
                    return None;
                }
                let due = sub.due_at()?;
                let startup = self.startup_refresh.contains(&sub.id);
                let due = if startup { due.min(now) } else { due };
                Some((
                    due.max(self.retry_after.get(&sub.id).copied().unwrap_or(0)),
                    sub,
                    startup,
                ))
            })
            .min_by_key(|(due, _, _)| *due)
    }
    fn reconfigure(&mut self) {
        #[cfg(target_os = "linux")]
        if self.want_connected
            && self.settings.mode == Mode::Tun
            && let Err(error) = eivro::domain_dns::check_ranges()
        {
            self.error = Some(format!("{error} Переподключение не выполнено."));
            return;
        }
        self.apply_saved_connection();
    }

    /// A settings transaction already checked the live TUN ranges before saving.
    /// Rechecking here could reject the switch *after* the saved selection changed.
    /// Runtime-only reconnects still preflight above, and the helper checks on Start.
    fn apply_saved_connection(&mut self) {
        self.diagnostics.invalidate_and_cancel();
        if self.want_connected
            && let Some(session) = &mut self.session
        {
            // A manual change supersedes an in-flight automatic attempt whose
            // retry deadline has already been consumed. Restart after it stops.
            self.recovery.cancel();
            session.restart();
            self.stopping = true;
            self.running = false;
            self.reconnect_pending = true;
        } else if self.want_connected {
            self.recovery.schedule(std::time::Instant::now());
        }
    }
    fn requires_consent(&self, uri: &str) -> bool {
        eivro::import::plain_proxy(uri) && self.proxy_consent.as_deref() != Some(uri)
    }

    fn connect(&mut self, ctx: &egui::Context) {
        if self.quitting || (self.stopping && !self.want_connected) {
            return;
        }
        self.diagnostics.invalidate_and_cancel();
        let wanted = self.want_connected;
        self.recovery.cancel();
        if wanted {
            self.proxy_consent = None;
        }
        if let Some(session) = &mut self.session {
            self.want_connected = false;
            self.guard_session = false;
            self.reconnect_pending = false;
            session.stop();
            self.stopping = true;
            self.running = false;
        } else if wanted {
            self.want_connected = false;
            self.guard_session = false;
            if let Err(e) = self.tun.release() {
                self.error = Some(e);
            }
        } else {
            if self.diagnostics_connection_blocked() {
                return;
            }
            if self.settings.selected_profile().is_none() {
                // The tray toggle is also available before a user imports a server.
                // Bring them to the same picker the connection page offers.
                self.show_window(ctx);
                self.navigate(Page::Connection, ctx);
                self.catalog_open = true;
                return;
            }
            if let Some(profile) = self.settings.selected_profile()
                && self.requires_consent(&profile.uri)
            {
                self.proxy_prompt = Some((profile.uri.clone(), None));
                self.show_window(ctx);
                return;
            }
            #[cfg(target_os = "linux")]
            self.tun.allow_authorization();
            self.want_connected = true;
            self.start_connection(ctx);
        }
    }
    fn start_connection(&mut self, ctx: &egui::Context) {
        if self.quitting {
            return;
        }
        self.diagnostics.invalidate_and_cancel();
        if self
            .settings
            .selected_profile()
            .is_some_and(|p| self.requires_consent(&p.uri))
        {
            self.want_connected = false;
            self.recovery.cancel();
            self.error = Some(
                "Для прокси без шифрования нажмите «Подключиться» и подтвердите выбор.".into(),
            );
            return;
        }
        if self.settings.mode != Mode::Tun || !self.settings.kill_switch {
            self.guard_session = false;
        }
        if self.settings.mode != Mode::Tun || !self.settings.kill_switch {
            #[cfg(target_os = "linux")]
            let released = if self.settings.mode == Mode::Tun {
                self.tun.prepare()
            } else {
                self.tun.release()
            };
            #[cfg(not(target_os = "linux"))]
            let released = self.tun.release();
            if let Err(e) = released {
                self.error = Some(e);
                self.want_connected = false;
                return;
            }
        }
        let Some(profile) = self.settings.selected_profile() else {
            self.want_connected = false;
            self.guard_session = false;
            if let Err(e) = self.tun.release() {
                self.error = Some(e);
            }
            return;
        };
        if !eivro::import::plain_proxy(&profile.uri) {
            self.proxy_consent = None;
        }
        self.attempt.begin(self.settings.mode, &profile.uri);
        let req = self.connection_request(profile.uri.clone());
        let ctx = ctx.clone();
        match Session::start_with_controller(
            req,
            self.settings.mode,
            Arc::new(move || ctx.request_repaint()),
            self.tun.clone(),
        ) {
            Ok((session, events)) => {
                self.phase = "Подключение…";
                self.session = Some(session);
                self.events = Some(events);
                self.error = None;
            }
            Err(e) => {
                self.attempt.fail(&e);
                self.error = Some(e);
                self.proxy_consent = None;
                if self.guard_session {
                    self.recovery.recovering = true;
                    self.recovery.exhausted = true;
                    self.recovery.due = None;
                } else {
                    self.want_connected = false;
                }
            }
        }
    }
    fn connection_request(&self, uri: String) -> ConnectRequest {
        ConnectRequest {
            ru_preset: self.settings.routing_profiles[self.settings.selected_routing]
                .ru_preset
                .clone(),
            connections: self.settings.connections.clone(),
            probe_port: None,
            kill_switch: self.settings.kill_switch && self.settings.mode == Mode::Tun,
            policies: self.settings.routing_profiles[self.settings.selected_routing]
                .rules
                .clone(),
            bridge_port: None,
            uri,
            bypass: vec![],
            port: self.settings.port,
        }
    }
}

fn startup_refreshes(settings: &Settings, now: u64) -> std::collections::HashSet<u64> {
    settings
        .subscriptions
        .iter()
        .filter(|sub| {
            sub.interval().is_some()
                && sub
                    .refreshed_at
                    .is_none_or(|last| now.saturating_sub(last) >= 300)
        })
        .map(|sub| sub.id)
        .collect()
}

fn network_settings_changed(old: &Settings, next: &Settings) -> bool {
    fn enabled(
        profile: Option<&eivro::policy::RoutingProfile>,
    ) -> impl Iterator<Item = &eivro::policy::PolicyRule> {
        profile
            .into_iter()
            .flat_map(|p| &p.rules)
            .filter(|r| r.enabled)
    }
    let old_profile = old.routing_profiles.get(old.selected_routing);
    let next_profile = next.routing_profiles.get(next.selected_routing);
    if old.mode != next.mode
        || old.port != next.port
        || old.kill_switch != next.kill_switch
        || old.selected_profile().map(catalog::effective_connection)
            != next.selected_profile().map(catalog::effective_connection)
        || old_profile.map(|p| &p.ru_preset) != next_profile.map(|p| &p.ru_preset)
        || enabled(old_profile).ne(enabled(next_profile))
    {
        return true;
    }
    let used =
        |id| enabled(next_profile).any(|rule| rule.action == eivro::policy::Action::Connection(id));
    if old.connections.iter().filter(|c| used(c.id)).any(|c| {
        next.connections
            .iter()
            .find(|n| n.id == c.id)
            .is_none_or(|n| c.interface != n.interface || c.dns != n.dns)
    }) || next
        .connections
        .iter()
        .filter(|c| used(c.id))
        .any(|c| !old.connections.iter().any(|o| o.id == c.id))
    {
        return true;
    }
    // Linux TUN also pins gateway addresses for inactive routing profiles.
    #[cfg(target_os = "linux")]
    if next.mode == Mode::Tun {
        let gateways = |s: &Settings| {
            s.connections
                .iter()
                .filter_map(|c| c.gateway.as_deref())
                .map(str::to_owned)
                .collect::<std::collections::BTreeSet<_>>()
        };
        return gateways(old) != gateways(next);
    }
    false
}

fn contrast(c: Color32) -> Color32 {
    if design::luminance(c) > 0.179_128 {
        Color32::BLACK
    } else {
        Color32::WHITE
    }
}

impl eframe::App for App {
    #[cfg(windows)]
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        visuals.panel_fill.to_normalized_gamma_f32()
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        #[cfg(windows)]
        if self.native_theme != Some(self.settings.theme) {
            ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(
                if self.settings.theme == Theme::Dark {
                    egui::SystemTheme::Dark
                } else {
                    egui::SystemTheme::Light
                },
            ));
            self.native_theme = Some(self.settings.theme);
        }
        self.desktop_events(ctx);
        self.receive(ctx);
        #[cfg(target_os = "linux")]
        self.poll_quit(ctx);
        self.recover(ctx);
        self.auto_refresh(ctx);
        if let Some(desktop) = &mut self.desktop {
            let status = if self.running {
                "Подключено"
            } else if self.want_connected {
                "Подключение…"
            } else {
                "Отключено"
            };
            desktop.update(self.running, self.want_connected, status);
            #[cfg(target_os = "macos")]
            desktop.appearance(self.settings.theme == Theme::Dark);
        }
        self.handle_close(ctx);
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() {
            if let Some(dialog) = &mut self.trust_dialog {
                if dropped.len() == 1
                    && let Some(path) = dropped[0].path.as_deref()
                {
                    dialog.load_path(path, ctx);
                }
            } else if self.import_result.is_some() || self.file_picker.is_some() {
                self.error = Some("Дождитесь текущего обновления.".into());
            } else if dropped.len() != 1 {
                self.error = Some("Перетащите один файл или архив.".into());
            } else if let Some(path) = dropped[0].path.as_ref() {
                self.import_ca = None;
                self.start_job(path.to_string_lossy().into_owned(), None, ctx);
            }
        }
        let p = self.palette();
        let mut visuals = if self.settings.theme == Theme::Dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.panel_fill = p.bg;
        visuals.window_fill = p.card;
        visuals.extreme_bg_color = p.raised;
        visuals.override_text_color = Some(p.text);
        visuals.window_stroke = Stroke::new(1.0_f32, p.line);
        visuals.window_corner_radius = 16.into();
        visuals.selection.bg_fill = p.accent.gamma_multiply(0.22);
        visuals.selection.stroke = Stroke::new(1.0_f32, p.text);
        visuals.widgets.noninteractive.bg_fill = p.raised;
        visuals.widgets.noninteractive.weak_bg_fill = p.raised;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.line);
        visuals.widgets.inactive.bg_fill = p.raised;
        visuals.widgets.inactive.weak_bg_fill = p.raised;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, p.line);
        visuals.widgets.hovered.bg_fill = p.raised;
        visuals.widgets.hovered.weak_bg_fill = p.accent.gamma_multiply(0.16);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, p.accent);
        visuals.widgets.active.bg_fill = p.accent;
        visuals.widgets.active.weak_bg_fill = p.accent.gamma_multiply(0.26);
        visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, p.text);
        for widgets in [
            &mut visuals.widgets.inactive,
            &mut visuals.widgets.hovered,
            &mut visuals.widgets.active,
            &mut visuals.widgets.open,
        ] {
            widgets.corner_radius = 3.into();
            widgets.expansion = 0.0;
        }
        ctx.set_visuals(visuals);
        ctx.style_mut(|style| {
            style.animation_time = if self.settings.reduced_motion {
                0.0
            } else {
                0.16
            }
        });
        self.poll_network(ctx);
        self.poll_diagnostics(ctx);
        if self.appearance {
            self.page = Page::Settings;
            self.appearance = false;
        }
        if self.subscriptions_open {
            self.page = Page::Subscriptions;
            self.subscriptions_open = false;
        }
        #[cfg(feature = "qa")]
        if std::env::var("EIVRO_QA_ANIMATE").as_deref() == Ok("1") {
            let now = ctx.input(|i| i.time);
            let start = ctx.data_mut(|d| {
                *d.get_temp_mut_or_insert_with(egui::Id::new("qa-motion-start"), || now)
            });
            let done = ctx.data(|d| {
                d.get_temp::<bool>(egui::Id::new("qa-motion-done"))
                    .unwrap_or(false)
            });
            if !done {
                if now - start >= 0.85 {
                    self.catalog_open = true;
                    ctx.data_mut(|d| d.insert_temp(egui::Id::new("qa-motion-done"), true));
                } else {
                    ctx.request_repaint_after(std::time::Duration::from_secs_f64(
                        0.85 - (now - start),
                    ));
                }
            }
        }
        #[cfg(feature = "qa")]
        if std::env::var("EIVRO_QA_FIXTURE").as_deref() == Ok("1")
            && std::env::var("EIVRO_QA_CONNECTION_EFFECT").as_deref() == Ok("1")
        {
            // Isolated visual recording only: never starts a network session.
            let now = ctx.input(|i| i.time);
            let start = ctx.data_mut(|d| {
                *d.get_temp_mut_or_insert_with(egui::Id::new("qa-connection-effect"), || now)
            });
            let age = now - start;
            self.running = (1.2..6.0).contains(&age);
            self.want_connected = (0.6..6.0).contains(&age);
            self.helper_ready = true;
            for deadline in [0.6, 1.2, 6.0] {
                if age < deadline {
                    ctx.request_repaint_after(std::time::Duration::from_secs_f64(deadline - age));
                    break;
                }
            }
        }
        self.sync_connection_effect(ctx);
        let previous_focus = ctx.memory(|m| m.focused());
        self.shell(ctx, p);
        self.catalog(ctx, p);
        self.dialogs(ctx, p);
        self.diagnostics_dialog(ctx, p);
        #[cfg(target_os = "linux")]
        self.quit_dialog(ctx, p);
        #[cfg(target_os = "linux")]
        let exit_modal = self.exit_error.is_some() || self.diagnostics.modal_open();
        #[cfg(not(target_os = "linux"))]
        let exit_modal = self.diagnostics.modal_open();
        let modal_open = exit_modal
            || self.proxy_prompt.is_some()
            || self.navigation_overlay
            || self.catalog_open
            || self.import_open
            || self.trust_dialog.is_some()
            || self.delete_server
            || self.delete_subscription.is_some()
            || self.rename_subscription.is_some()
            || (self.page == Page::Routes && self.editor.as_ref().is_some_and(Editor::modal_open));
        if modal_open && !self.modal_was_open {
            self.modal_return_focus = previous_focus.or(self.navigation_button);
        } else if !modal_open && let Some(id) = self.modal_return_focus {
            // egui retires the modal layer at the end of the following frame.
            // Returning focus sooner lets that layer discard it again.
            if ctx.memory(|m| m.top_modal_layer().is_none()) {
                let target = ctx
                    .read_response(id)
                    .filter(|r| r.enabled())
                    .map(|r| r.id)
                    .or(self.navigation_button);
                if let Some(target) = target {
                    ctx.memory_mut(|m| m.request_focus(target));
                }
                self.modal_return_focus = None;
            }
            ctx.request_repaint();
        }
        self.modal_was_open = modal_open;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[cfg(target_os = "linux")]
    use std::time::Instant;
    fn model() -> App {
        let mut settings = Settings {
            port: std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port(),
            mode: Mode::Local,
            ..Settings::default()
        };
        let profiles = (1..=2)
            .map(|n| eivro::import::Profile {
                name: format!("Server {n}"),
                uri: format!("ss://chacha20-ietf-poly1305:synthetic@127.0.0.1:{n}"),
            })
            .collect();
        settings
            .apply_document(
                None,
                Document {
                    unavailable: vec![],
                    name: "Synthetic".into(),
                    source: None,
                    profiles,
                    metadata: Default::default(),
                },
            )
            .unwrap();
        App::model(settings, None, None)
    }
    #[test]
    fn attempt_reports_effective_transport_without_private_fields() {
        let mut attempt = ConnectionAttempt::default();
        let uri = "vless://a3ba7b44-3275-42e7-9a54-30aa2bde0437@private.example?security=tls&fp=firefox&type=ws&alpn=h2,h3&path=%2Fsecret";
        attempt.begin(Mode::Proxy, uri);
        let report = attempt.stages.join(" ");
        assert!(report.contains("Xray") && report.contains("WebSocket · ALPN http/1.1"));
        assert!(
            !report.contains("private")
                && !report.contains("secret")
                && !report.contains("a3ba7b44")
        );
        attempt.begin(Mode::Tun, &uri.replace("type=ws", "type=xhttp"));
        let report = attempt.stages.join(" ");
        assert!(report.contains("XHTTP") && !report.contains("WebSocket"));
        assert!(report.contains("Начало подключения"));
    }
    #[test]
    fn plain_proxy_consent_blocks_autostart_rotation_and_silent_switches() {
        let ctx = egui::Context::default();
        let mut app = model();
        let first = "socks5://lab:first@edge.example:1080";
        let rotated = "socks5://lab:second@edge.example:1080";
        app.settings.current_mut().unwrap().profiles[0].uri = first.into();
        app.connect(&ctx);
        assert!(app.proxy_prompt.is_some() && app.session.is_none() && !app.want_connected);
        app.proxy_prompt = None;
        app.want_connected = true;
        app.start_connection(&ctx);
        assert!(!app.want_connected && app.session.is_none());
        assert!(app.proxy_prompt.is_none());
        app.proxy_consent = Some(first.into());
        assert!(!app.requires_consent(first));
        assert!(app.requires_consent(rotated));
        app.want_connected = true;
        let mut next = app.settings.clone();
        next.current_mut().unwrap().profiles[0].uri = rotated.into();
        let error = app.save_settings_checked(next, || Ok(())).unwrap_err();
        assert!(error.contains("прокси без шифрования") && !error.contains("second"));
        assert_eq!(app.settings.selected_profile().unwrap().uri, first);
        app.connect(&ctx);
        assert!(app.proxy_consent.is_none());
    }
    fn subscription_document(port: u16) -> Document {
        Document {
            unavailable: vec![],
            name: "Synthetic".into(),
            source: Some("https://provider.example/sub/synthetic".into()),
            profiles: (0..2)
                .map(|n| eivro::import::Profile {
                    name: format!("Server {}", n + 1),
                    uri: format!(
                        "ss://chacha20-ietf-poly1305:synthetic@127.0.0.1:{}",
                        port + n
                    ),
                })
                .collect(),
            metadata: Default::default(),
        }
    }
    #[test]
    fn numeric_https_is_a_live_session_notice_and_clears_on_stop() {
        let mut app = model();
        let (tx, rx) = mpsc::channel();
        app.events = Some(rx);
        let ctx = egui::Context::default();
        tx.send(Event::AddressOnly).unwrap();
        app.receive(&ctx);
        assert!(app.running && app.address_only && app.error.is_none());
        tx.send(Event::Stopped).unwrap();
        app.receive(&ctx);
        assert!(!app.running && !app.address_only && app.error.is_none());
    }

    #[test]
    fn startup_refresh_respects_policy_recent_updates_and_backoff() {
        let now = 10_000;
        let mut settings = Settings::default();
        let cases = [
            (UpdatePolicy::Provider, Some(1), Some(now - 300), true, true),
            (UpdatePolicy::EveryHours(2), None, None, true, true),
            (
                UpdatePolicy::EveryHours(1),
                None,
                Some(now - 299),
                true,
                false,
            ),
            (UpdatePolicy::Manual, Some(1), None, true, false),
            (UpdatePolicy::Provider, None, None, true, false),
            (UpdatePolicy::EveryHours(1), None, None, false, false),
        ];
        for (index, (policy, hours, last, remote, _)) in cases.into_iter().enumerate() {
            let mut doc = subscription_document(443);
            doc.metadata.interval_hours = hours;
            if !remote {
                doc.source = None;
            }
            let mut sub = doc.into_subscription(index as u64 + 1);
            sub.update = policy;
            sub.refreshed_at = last;
            settings.subscriptions.push(sub);
        }
        let mut app = App::model(settings, None, None);
        app.startup_refresh = startup_refreshes(&app.settings, now);
        for (index, (_, _, _, _, expected)) in cases.into_iter().enumerate() {
            assert_eq!(app.startup_refresh.contains(&(index as u64 + 1)), expected);
        }
        let scheduled = |app: &App| {
            app.next_refresh(now)
                .map(|(due, sub, startup)| (due, sub.id, startup))
        };
        assert_eq!(scheduled(&app), Some((7200, 2, true)));
        app.startup_refresh.remove(&2);
        app.retry_after.insert(2, now + 300);
        assert_eq!(scheduled(&app), Some((now, 1, true)));
        app.startup_refresh.remove(&1);
        assert_eq!(scheduled(&app), Some((now + 300, 2, false)));
    }

    #[test]
    fn startup_refresh_applies_unchanged_endpoints_and_defers_an_active_rotation() {
        let dir = std::env::temp_dir().join(format!(
            "eivro-ui-startup-refresh-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("settings.json");
        let mut settings = Settings::default();
        settings
            .apply_document(None, subscription_document(443))
            .unwrap();
        storage::save(&path, &settings).unwrap();
        let mut app = App::model(settings, Some(path.clone()), None);
        app.want_connected = true;
        app.running = true;
        let previous = app.settings.selected_profile().unwrap().uri.clone();

        let mut same = subscription_document(443);
        same.metadata.title = "Updated".into();
        app.apply_import(Ok(same), Some(1), true, || Ok(()));
        assert_eq!(app.settings.current().unwrap().name, "Updated");
        assert!(app.deferred_refreshes.is_empty());
        assert!(app.running && !app.stopping);

        let (tx, rx) = mpsc::channel();
        app.import_result = Some(rx);
        app.import_target = Some(1);
        app.startup_import = true;
        tx.send(Ok(subscription_document(8443))).unwrap();
        app.receive_checked(&egui::Context::default(), || Ok(()));
        assert!(app.deferred_refreshes.contains_key(&1));
        assert!(!app.startup_import);
        assert_eq!(app.settings.selected_profile().unwrap().uri, previous);
        assert_eq!(
            storage::load(&path)
                .unwrap()
                .selected_profile()
                .unwrap()
                .uri,
            previous
        );
        assert!(app.running && !app.stopping && app.recovery.due.is_none());

        app.want_connected = false;
        app.running = false;
        app.receive_checked(&egui::Context::default(), || Ok(()));
        assert!(app.deferred_refreshes.is_empty());
        assert!(
            storage::load(&path)
                .unwrap()
                .selected_profile()
                .unwrap()
                .uri
                .ends_with(":8443")
        );
        assert!(app.recovery.due.is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn startup_recovers_stale_proxy_even_when_settings_cannot_load() {
        let dir = std::env::temp_dir().join(format!(
            "eivro-ui-startup-recovery-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("settings.json");
        storage::save(&path, &Settings::default()).unwrap();
        std::fs::write(&path, b"{damaged settings").unwrap();
        for source in [
            Ok(path.clone()),
            Err("Configuration migration failed".into()),
        ] {
            let recovered = std::cell::Cell::new(false);
            let app = App::load_model(source, || {
                recovered.set(true);
                Ok(())
            });
            assert!(recovered.get());
            assert!(app.error.is_some() && app.path.is_none());
            assert!(app.settings.subscriptions.is_empty());
            assert_eq!(std::fs::read(&path).unwrap(), b"{damaged settings");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn subscription_changes_are_published_only_after_settings_are_saved() {
        for target in [None, Some(1)] {
            let dir = std::env::temp_dir().join(format!(
                "eivro-ui-import-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let path = dir.join("settings.json");
            let mut settings = Settings::default();
            settings
                .apply_document(None, subscription_document(443))
                .unwrap();
            settings.current_mut().unwrap().selected = 1;
            settings.routing_profiles[0]
                .add_addresses("example.test", eivro::policy::Action::Direct)
                .unwrap();
            storage::save(&path, &settings).unwrap();
            let before = serde_json::to_value(&settings).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let mut app = App::model(settings, Some(path.clone()), None);
            app.want_connected = true;
            app.import_open = target.is_none();
            app.import_text = "Synthetic input".into();
            app.import_reveal = true;
            if let Some(id) = target {
                app.retry_after.insert(id, 1);
                app.refresh_errors.insert(id, "Previous failure".into());
            }
            let mut document = subscription_document(445);
            if target.is_none() {
                document.source = Some("https://other.example/sub/synthetic".into());
            }
            #[cfg(unix)]
            let temp = dir.join(format!(".settings-{}.tmp", std::process::id()));
            #[cfg(unix)]
            std::fs::write(&temp, b"Synthetic write conflict").unwrap();
            #[cfg(windows)]
            let write_conflict = {
                use std::os::windows::fs::OpenOptionsExt;
                // A reader which does not share DELETE prevents atomic replace.
                std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(1)
                    .open(&path)
                    .unwrap()
            };
            let (tx, rx) = mpsc::channel();
            app.import_result = Some(rx);
            app.import_target = target;
            tx.send(Ok(document.clone())).unwrap();
            let now = catalog::now();
            app.receive(&egui::Context::default());
            assert_eq!(serde_json::to_value(&app.settings).unwrap(), before);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert!(app.recovery.due.is_none());
            assert!(app.want_connected);
            let error = if let Some(id) = target {
                assert!(app.retry_after[&id] >= now + 300);
                &app.refresh_errors[&id]
            } else {
                assert!(app.import_open && app.import_reveal);
                assert_eq!(app.import_text, "Synthetic input");
                app.error.as_ref().unwrap()
            };
            #[cfg(unix)]
            assert_eq!(error, "Не удалось создать временный файл настроек.");
            #[cfg(windows)]
            assert_eq!(error, "Не удалось заменить настройки.");

            #[cfg(unix)]
            std::fs::remove_file(&temp).unwrap();
            #[cfg(windows)]
            drop(write_conflict);
            let (tx, rx) = mpsc::channel();
            app.import_result = Some(rx);
            app.import_target = target;
            tx.send(Ok(document)).unwrap();
            app.receive(&egui::Context::default());
            assert_eq!(
                serde_json::to_value(storage::load(&path).unwrap()).unwrap(),
                serde_json::to_value(&app.settings).unwrap()
            );
            assert_eq!(app.settings.current().unwrap().selected, 1);
            assert_eq!(
                app.settings.routing_profiles[0].rules[0].target.value(),
                "example.test"
            );
            assert_eq!(app.recovery.due.is_some(), target.is_some());
            if let Some(id) = target {
                assert!(!app.retry_after.contains_key(&id));
                assert!(!app.refresh_errors.contains_key(&id));
                assert!(
                    app.settings
                        .selected_profile()
                        .unwrap()
                        .uri
                        .ends_with(":446")
                );
            } else {
                assert_eq!(app.settings.subscriptions.len(), 2);
                assert!(!app.import_open && !app.import_reveal);
                assert!(app.import_text.is_empty());
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn connection_request_contains_only_the_selected_profile_and_preset() {
        use eivro::{
            network::{Connection, Dns},
            policy::{Action, RoutingProfile},
        };
        let mut app = model();
        app.settings.connections = vec![Connection {
            gateway: None,
            id: 1,
            name: "Unused exit".into(),
            interface: "work0".into(),
            dns: Dns::Manual(vec!["10.50.0.53".parse().unwrap()]),
        }];
        app.settings.routing_profiles[0]
            .add_addresses("old-only.test", Action::Direct)
            .unwrap();
        let mut second = RoutingProfile {
            name: "Second".into(),
            ..Default::default()
        };
        second
            .add_addresses("new-only.test", Action::Direct)
            .unwrap();
        app.settings.routing_profiles.push(second);
        let uri = app.settings.selected_profile().unwrap().uri.clone();
        for (selected, present, absent) in [
            (0, "old-only.test", "new-only.test"),
            (3, "new-only.test", "old-only.test"),
            (0, "old-only.test", "new-only.test"),
        ] {
            app.settings.selected_routing = selected;
            let req = app.connection_request(uri.clone());
            assert_eq!(req.policies.len(), 1);
            assert_eq!(req.policies[0].target.value(), present);
            assert!(req.ru_preset.is_none() && req.bypass.is_empty());
            let config = eivro::config::generate(&req, Mode::Local)
                .unwrap()
                .to_string();
            assert!(config.contains(present));
            assert!(
                !config.contains(absent)
                    && !config.contains("network-1")
                    && !config.contains("ru-direct")
            );
        }
        app.settings.selected_routing = 1;
        assert!(app.connection_request(uri.clone()).ru_preset.is_some());
        app.settings.selected_routing = 0;
        assert!(app.connection_request(uri).ru_preset.is_none());
    }
    #[test]
    fn subscription_refresh_errors_preserve_settings_and_schedule_retry() {
        let dir = std::env::temp_dir().join(format!(
            "eivro-ui-refresh-errors-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("settings.json");
        let mut settings = Settings::default();
        settings
            .apply_document(None, subscription_document(443))
            .unwrap();
        settings.current_mut().unwrap().selected = 1;
        settings.routing_profiles[0]
            .add_addresses("example.test", eivro::policy::Action::Direct)
            .unwrap();
        storage::save(&path, &settings).unwrap();
        let before = serde_json::to_value(&settings).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let selected = settings.selected_profile().unwrap().uri.clone();
        let mut app = App::model(settings, Some(path.clone()), None);
        app.want_connected = true;
        app.running = true;
        for error in [
            "HTTP 401: доступ к подписке запрещён. Проверьте ссылку и срок действия.",
            "HTTP 429: провайдер ограничил частоту обновлений. Повторите позже.",
            "HTTP 500: сервис подписок временно недоступен. Повторите позже.",
            "Время загрузки подписки истекло. Проверьте сеть и повторите позже.",
            "Некорректный JSON подписки.",
        ] {
            let (tx, rx) = mpsc::channel();
            app.import_result = Some(rx);
            app.import_target = Some(1);
            app.retry_after.insert(1, 0);
            tx.send(Err(error.into())).unwrap();
            let now = catalog::now();
            app.receive(&egui::Context::default());
            assert_eq!(serde_json::to_value(&app.settings).unwrap(), before);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert_eq!(app.settings.selected_profile().unwrap().uri, selected);
            assert_eq!(
                app.settings.routing_profiles[0].rules[0].target.value(),
                "example.test"
            );
            assert!(app.want_connected && app.running);
            assert!(!app.stopping && !app.reconnect_pending);
            assert!(app.recovery.due.is_none());
            assert_eq!(app.refresh_errors[&1], error);
            assert!((now + 300..=catalog::now() + 300).contains(&app.retry_after[&1]));
            assert!(app.import_result.is_none() && app.import_target.is_none());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn subscription_import_is_not_applied_when_saving_is_disabled() {
        let mut app = App::model(Settings::default(), None, None);
        let before = serde_json::to_value(&app.settings).unwrap();
        app.import_open = true;
        app.import_text = "Synthetic input".into();
        let (tx, rx) = mpsc::channel();
        app.import_result = Some(rx);
        tx.send(Ok(subscription_document(443))).unwrap();
        app.receive(&egui::Context::default());
        assert_eq!(serde_json::to_value(&app.settings).unwrap(), before);
        assert!(app.import_open);
        assert_eq!(app.import_text, "Synthetic input");
        assert_eq!(
            app.error.as_deref(),
            Some("Сохранение отключено: сначала исправьте файл настроек. Обновление не применено.")
        );
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn subscription_preflight_preserves_live_settings_and_allows_metadata_updates() {
        for target in [None, Some(1)] {
            let dir = std::env::temp_dir().join(format!(
                "eivro-ui-subscription-preflight-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let path = dir.join("settings.json");
            let original = subscription_document(443);
            let mut settings = Settings {
                mode: Mode::Tun,
                ..Default::default()
            };
            settings.apply_document(None, original.clone()).unwrap();
            storage::save(&path, &settings).unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let before = serde_json::to_value(&settings).unwrap();
            let mut app = App::model(settings, Some(path.clone()), None);
            app.want_connected = true;
            app.running = true;
            app.import_open = target.is_none();
            app.import_text = "Synthetic input".into();
            let (tx, rx) = mpsc::channel();
            app.import_result = Some(rx);
            app.import_target = target;
            tx.send(Ok(subscription_document(8443))).unwrap();
            let now = catalog::now();
            app.receive_checked(&egui::Context::default(), || {
                Err("Синтетический конфликт DNS".into())
            });
            assert_eq!(serde_json::to_value(&app.settings).unwrap(), before);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert!(app.running && app.want_connected);
            assert!(!app.stopping && !app.reconnect_pending && app.recovery.due.is_none());
            let error = if let Some(id) = target {
                assert!(app.retry_after[&id] >= now + 300);
                &app.refresh_errors[&id]
            } else {
                assert!(app.import_open);
                assert_eq!(app.import_text, "Synthetic input");
                app.error.as_ref().unwrap()
            };
            assert!(error.contains("Синтетический конфликт DNS"));

            let mut metadata_only = original;
            metadata_only.metadata.title = "Updated title".into();
            metadata_only.profiles[0].uri.push_str("#Renamed");
            let (tx, rx) = mpsc::channel();
            app.import_result = Some(rx);
            app.import_target = target;
            tx.send(Ok(metadata_only)).unwrap();
            app.receive_checked(&egui::Context::default(), || {
                panic!("Metadata updates must not require a network preflight")
            });
            assert_eq!(app.settings.current().unwrap().name, "Updated title");
            assert!(app.running && app.want_connected && app.recovery.due.is_none());
            assert_eq!(
                serde_json::to_value(storage::load(&path).unwrap()).unwrap(),
                serde_json::to_value(&app.settings).unwrap()
            );
            if let Some(id) = target {
                assert!(!app.retry_after.contains_key(&id));
                assert!(!app.refresh_errors.contains_key(&id));
            } else {
                assert!(!app.import_open && app.import_text.is_empty());
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
    #[test]
    fn subscription_refresh_only_reconnects_when_the_selected_connection_changes() {
        let dir = std::env::temp_dir().join(format!(
            "eivro-ui-annotations-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join("settings.json");
        let mut original = subscription_document(443);
        original.profiles = (0..2)
            .map(|n| eivro::import::Profile {
                name: "Shared".into(),
                uri: format!(
                    "vless://a3ba7b44-3275-42e7-9a54-30aa2bde0437@edge{n}.example:443?security=tls&type=tcp&sni=cover.example#Shared"
                ),
            })
            .collect();
        let mut settings = Settings::default();
        settings.apply_document(None, original.clone()).unwrap();
        storage::save(&path, &settings).unwrap();
        let mut app = App::model(settings, Some(path.clone()), None);
        app.want_connected = true;
        let mut updated = original;
        updated.profiles.reverse();
        for profile in &mut updated.profiles {
            profile.uri = profile
                .uri
                .replace("#Shared", "&x-durev-sni-change=true#Shared");
        }
        let (tx, rx) = mpsc::channel();
        app.import_result = Some(rx);
        app.import_target = Some(1);
        tx.send(Ok(updated.clone())).unwrap();
        app.receive(&egui::Context::default());
        assert_eq!(app.settings.current().unwrap().selected, 1);
        assert!(app.recovery.due.is_none());
        assert_eq!(
            serde_json::to_value(storage::load(&path).unwrap()).unwrap(),
            serde_json::to_value(&app.settings).unwrap()
        );

        for (before, after) in [
            (
                "a3ba7b44-3275-42e7-9a54-30aa2bde0437",
                "a3ba7b44-3275-42e7-9a54-30aa2bde0438",
            ),
            ("sni=cover.example", "sni=other.example"),
            ("edge0.example", "other.example"),
        ] {
            app.recovery.cancel();
            updated.profiles[1].uri = updated.profiles[1].uri.replace(before, after);
            // Keep the name unique so credential/host rotation retains this endpoint.
            updated.profiles[1].name = "Selected".into();
            app.settings.current_mut().unwrap().profiles[1].name = "Selected".into();
            let (tx, rx) = mpsc::channel();
            app.import_result = Some(rx);
            app.import_target = Some(1);
            tx.send(Ok(updated.clone())).unwrap();
            app.receive(&egui::Context::default());
            assert_eq!(app.settings.current().unwrap().selected, 1);
            assert!(app.recovery.due.is_some(), "{before}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn close_hides_only_when_a_tray_host_is_available() {
        for (online, window_hiding) in [(false, true), (true, true), (true, false)] {
            let mut app = model();
            app.tray_online = online;
            app.window_hiding = window_hiding;
            let ctx = egui::Context::default();
            let mut input = egui::RawInput::default();
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .events
                .push(egui::ViewportEvent::Close);
            let output = ctx.run(input, |ctx| {
                // The close handling is shared with update below.
                app.handle_close(ctx);
            });
            assert_eq!(app.hidden, online && window_hiding);
            assert!(
                output.viewport_output[&egui::ViewportId::ROOT]
                    .commands
                    .iter()
                    .any(|c| matches!(c, egui::ViewportCommand::CancelClose))
            );
            if online && window_hiding {
                assert!(
                    output.viewport_output[&egui::ViewportId::ROOT]
                        .commands
                        .iter()
                        .any(|c| matches!(c, egui::ViewportCommand::Visible(false)))
                );
            }
        }
    }
    #[test]
    fn idle_window_stops_requesting_frames() {
        use eframe::App as _;
        let ctx = egui::Context::default();
        crate::emoji::install(&ctx);
        let mut frame = eframe::Frame::_new_kittest();
        let mut app = App::model(Settings::default(), None, None);
        for pass in 0..20 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(960.0, 760.0),
                )),
                time: Some(pass as f64),
                ..Default::default()
            };
            let output = ctx.run(input, |ctx| app.update(ctx, &mut frame));
            if pass > 10 {
                assert!(
                    output.viewport_output[&egui::ViewportId::ROOT].repaint_delay
                        > Duration::from_secs(60),
                    "idle repaint: {:?}",
                    ctx.repaint_causes()
                );
            }
        }
    }
    #[test]
    fn navigation_can_hide_reopen_and_escape_without_a_repaint_loop() {
        use eframe::App as _;
        for width in [960.0, 650.0] {
            let ctx = egui::Context::default();
            crate::emoji::install(&ctx);
            let mut frame = eframe::Frame::_new_kittest();
            let mut app = App::model(Settings::default(), None, None);
            for step in 0..38 {
                let modifiers = if [2, 12].contains(&step) {
                    if cfg!(target_os = "macos") {
                        egui::Modifiers::MAC_CMD
                    } else {
                        egui::Modifiers::CTRL
                    }
                } else {
                    egui::Modifiers::NONE
                };
                let key = if [2, 12].contains(&step) {
                    Some(egui::Key::B)
                } else if step == 22 {
                    Some(egui::Key::Escape)
                } else {
                    None
                };
                let output = ctx.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            Vec2::new(width, 760.0),
                        )),
                        time: Some(step as f64 * 0.1),
                        modifiers,
                        events: key
                            .map(|key| egui::Event::Key {
                                key,
                                physical_key: None,
                                pressed: true,
                                repeat: false,
                                modifiers,
                            })
                            .into_iter()
                            .collect(),
                        ..Default::default()
                    },
                    |ctx| app.update(ctx, &mut frame),
                );
                if step == 8 {
                    if width < 780.0 {
                        assert!(app.navigation_overlay);
                    } else {
                        assert!(!app.sidebar_open);
                    }
                }
                if step == 18 {
                    if width < 780.0 {
                        assert!(!app.navigation_overlay);
                        app.navigation_overlay = true;
                    } else {
                        assert!(app.sidebar_open);
                    }
                }
                if step > 32 {
                    assert!(!app.navigation_overlay);
                    assert!(
                        output.viewport_output[&egui::ViewportId::ROOT].repaint_delay
                            > Duration::from_secs(60)
                    );
                }
            }
        }
    }
    #[test]
    fn catalog_opens_closes_with_escape_and_stops_animating() {
        use eframe::App as _;
        let ctx = egui::Context::default();
        crate::emoji::install(&ctx);
        let mut frame = eframe::Frame::_new_kittest();
        let mut app = App::model(Settings::default(), None, None);
        for step in 0..35 {
            let mut events = vec![];
            if step == 2 {
                app.catalog_open = true;
            }
            if step == 12 {
                events.push(egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: egui::Modifiers::NONE,
                });
            }
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(960.0, 760.0),
                    )),
                    time: Some(step as f64 * 0.1),
                    events,
                    ..Default::default()
                },
                |ctx| app.update(ctx, &mut frame),
            );
            if step == 10 {
                assert!(app.catalog_open);
            }
            if step > 25 {
                assert!(!app.catalog_open);
                assert!(
                    output.viewport_output[&egui::ViewportId::ROOT].repaint_delay
                        > Duration::from_secs(60)
                );
            }
        }
    }
    #[test]
    fn closing_a_modal_restores_the_keyboard_trigger() {
        use eframe::App as _;
        let ctx = egui::Context::default();
        crate::emoji::install(&ctx);
        let mut frame = eframe::Frame::_new_kittest();
        let mut app = App::model(Settings::default(), None, None);
        let mut render = |app: &mut App, key: Option<egui::Key>| {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        Vec2::new(960.0, 760.0),
                    )),
                    events: key
                        .map(|key| egui::Event::Key {
                            key,
                            physical_key: None,
                            pressed: true,
                            repeat: false,
                            modifiers: egui::Modifiers::NONE,
                        })
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
                |ctx| app.update(ctx, &mut frame),
            );
        };
        render(&mut app, None);
        let trigger = app.navigation_button.unwrap();
        ctx.memory_mut(|m| m.request_focus(trigger));
        app.import_open = true;
        render(&mut app, None);
        render(&mut app, Some(egui::Key::Tab));
        assert_ne!(ctx.memory(|m| m.focused()), Some(trigger));
        render(&mut app, Some(egui::Key::Escape));
        assert!(!app.import_open);
        render(&mut app, None);
        render(&mut app, None);
        assert_eq!(ctx.memory(|m| m.focused()), Some(trigger));
    }
    #[test]
    fn failed_protected_connection_remains_held_when_automatic_recovery_is_off() {
        let mut app = model();
        app.settings.mode = Mode::Tun;
        app.settings.kill_switch = true;
        app.settings.reconnect = false;
        app.want_connected = true;
        app.running = false;
        app.guard_session = true; // A previously running protected session is restarting.
        let (tx, rx) = mpsc::channel();
        app.events = Some(rx);
        tx.send(Event::Failed("Синтетический обрыв ядра".into()))
            .unwrap();
        app.receive(&egui::Context::default());
        assert!(app.want_connected && app.recovery.exhausted);
        assert!(app.recovery.due.is_none() && app.session.is_none());
        app.connect(&egui::Context::default());
        assert!(!app.want_connected);
    }
    #[cfg(target_os = "linux")]
    fn wait(app: &mut App, ctx: &egui::Context, running: bool) {
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            app.receive(ctx);
            if app.running == running && (running || app.session.is_none()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("connection transition timed out: {:?}", app.error);
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn server_switch_and_rule_entry_work_while_connected() {
        let ctx = egui::Context::default();
        let mut app = model();
        app.connect(&ctx);
        wait(&mut app, &ctx, true);
        app.settings.current_mut().unwrap().selected = 1;
        app.reconfigure();
        assert!(app.stopping);
        wait(&mut app, &ctx, true);
        assert_eq!(app.settings.selected_profile().unwrap().name, "Server 2");
        app.settings.routing_profiles[0]
            .add_addresses("*.example.test", eivro::policy::Action::Direct)
            .unwrap();
        app.reconfigure();
        assert_eq!(
            app.settings.routing_profiles[0].rules[0].target.value(),
            "*.example.test"
        );
        wait(&mut app, &ctx, true);
        // A failed mode switch must settle in an error, not endlessly reconnect.
        app.settings.mode = Mode::Proxy;
        app.reconfigure();
        wait(&mut app, &ctx, false);
        assert!(!app.want_connected);
        assert!(app.error.as_ref().is_some_and(|e| e.contains("HTTPS")));
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn switch_during_automatic_connection_attempt_restarts_after_stop() {
        let ctx = egui::Context::default();
        let mut app = model();
        app.want_connected = true;
        let now = Instant::now();
        app.recovery.schedule(now);
        assert!(app.recovery.ready(now + Duration::from_secs(2)));
        app.start_connection(&ctx);
        assert!(app.session.is_some() && !app.running);
        assert!(app.recovery.recovering && app.recovery.due.is_none());
        app.settings.current_mut().unwrap().selected = 1;
        app.reconfigure();
        assert!(app.stopping && app.want_connected);
        wait(&mut app, &ctx, true);
        assert_eq!(app.settings.selected_profile().unwrap().name, "Server 2");
        assert!(!app.stopping && !app.recovery.recovering);
        app.connect(&ctx);
        wait(&mut app, &ctx, false);
        assert!(!app.want_connected);
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn disconnect_cancels_a_pending_switch() {
        let ctx = egui::Context::default();
        let mut app = model();
        app.connect(&ctx);
        wait(&mut app, &ctx, true);
        app.settings.current_mut().unwrap().selected = 1;
        app.reconfigure();
        app.connect(&ctx);
        wait(&mut app, &ctx, false);
        assert!(!app.want_connected);
    }
}
