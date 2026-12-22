use super::design::{ButtonTone, command, enabled_command, heading, modal};
use super::*;
use eivro::trust::{CertificateInfo, SourceCa};

pub(super) struct TrustDialog {
    target: Option<u64>,
    source: String,
    path: String,
    current: Option<eivro::Result<CertificateInfo>>,
    preview: Option<(SourceCa, CertificateInfo)>,
    reading: Option<Receiver<eivro::Result<SourceCa>>>,
    picker: Option<Receiver<Option<PathBuf>>>,
    error: Option<String>,
    details: bool,
}

impl TrustDialog {
    pub(super) fn new(target: Option<u64>, source: String, current: Option<SourceCa>) -> Self {
        Self {
            target,
            source,
            current: current.map(|ca| ca.info()),
            path: String::new(),
            preview: None,
            reading: None,
            picker: None,
            error: None,
            details: false,
        }
    }

    pub(super) fn load_path(&mut self, path: &std::path::Path, ctx: &egui::Context) {
        if self.reading.is_none() && self.picker.is_none() {
            self.path = path.to_string_lossy().into_owned();
            self.read(ctx);
        }
    }

    fn read(&mut self, ctx: &egui::Context) {
        self.error = None;
        self.preview = None;
        let path = PathBuf::from(self.path.trim());
        let source = self.source.clone();
        let ctx = ctx.clone();
        let (tx, rx) = mpsc::channel();
        self.reading = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(SourceCa::from_file(&source, &path));
            ctx.request_repaint();
        });
    }

    fn poll(&mut self) {
        let Some(rx) = self.reading.as_ref() else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err("Чтение прервано.".into()),
        };
        self.reading = None;
        match result.and_then(|ca| ca.info().map(|info| (ca, info))) {
            Ok(preview) => self.preview = Some(preview),
            Err(error) => self.error = Some(error),
        }
    }
}

fn certificate(ui: &mut egui::Ui, info: &CertificateInfo, p: Palette) {
    ui.label(RichText::new(&info.subject).strong());
    ui.label(
        RichText::new(format!("Действует до {}", info.expires))
            .small()
            .color(p.muted),
    );
    ui.label(RichText::new("SHA-256").small().color(p.muted));
    let fingerprint = info
        .fingerprint
        .as_bytes()
        .chunks(32)
        .map(|row| {
            row.chunks(8)
                .map(|block| std::str::from_utf8(block).expect("hex fingerprint"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n");
    ui.add(
        egui::Label::new(RichText::new(fingerprint).monospace().small())
            .wrap()
            .selectable(true),
    );
}

impl App {
    pub(super) fn trust_dialog(&mut self, ctx: &egui::Context, p: Palette) {
        let Some(mut dialog) = self.trust_dialog.take() else {
            return;
        };
        dialog.poll();
        if let Some(path) = dialogs::selected_path(&mut dialog.picker) {
            dialog.load_path(&path, ctx);
        }
        let busy = dialog.reading.is_some() || dialog.picker.is_some();
        let mut close = false;
        let mut change = None;
        let response = modal(ctx, "subscription-trust").show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 96.0).clamp(240.0, 460.0));
            ui.horizontal_wrapped(|ui| {
                ui.label(heading("Сертификат сети", 22.0));
                if command(ui, "?", ButtonTone::Quiet, Vec2::new(32.0,32.0), p)
                    .on_hover_text("Зачем нужен дополнительный CA").clicked() {
                    dialog.details = !dialog.details;
                }
            });
            let site = url::Url::parse(&dialog.source).map(|u| u.origin().ascii_serialization()).unwrap_or_default();
            ui.label(RichText::new(format!("Только эта подписка · {site}")).color(p.accent));
            ui.add_space(10.0);
            egui::ScrollArea::vertical().id_salt("trust-content")
                .max_height((ctx.content_rect().height()-225.0).max(100.0)).show(ui, |ui| {
                if dialog.details {
                    ui.label("Если рабочая сеть проверяет HTTPS, укажите её публичный сертификат CA. Eivro проверит имя и срок действия. Перенаправления используют обычную проверку.");
                    ui.add_space(8.0);
                }
                if let Some(current) = &dialog.current {
                    ui.label(RichText::new("Дополнительное доверие включено").color(p.accent));
                    match current {
                        Ok(info) => certificate(ui, info, p),
                        Err(error) => { ui.colored_label(p.error, error.as_str()); }
                    }
                    if command(ui,"Убрать доверие",ButtonTone::Danger,Vec2::ZERO,p).clicked() {
                        change = Some(None);
                    }
                    ui.separator();
                }
                ui.horizontal_wrapped(|ui| {
                    if enabled_command(ui, !busy, "Выбрать файл…", ButtonTone::Secondary, Vec2::ZERO, p).clicked() {
                        dialog.preview = None;
                        dialog.picker = Some(dialogs::pick_file(ctx, true));
                    }
                    ui.label(RichText::new("Сертификат CA · PEM или DER").small().color(p.muted));
                });
                let field = ui.add_enabled(!busy,
                    egui::TextEdit::singleline(&mut dialog.path)
                        .hint_text("Полный путь к файлу сертификата")
                        .char_limit(4096).desired_width(f32::INFINITY).margin(Vec2::new(10.0,9.0)));
                if field.changed() {
                    dialog.preview = None;
                    dialog.error = None;
                }
                if let Some((_, info)) = &dialog.preview {
                    certificate(ui,info,p);
                    ui.label(RichText::new("Владелец CA с доступом к сети сможет читать и изменять подписку. Сверьте отпечаток с администратором.").color(p.error));
                }
                if let Some(reason) = &dialog.error {
                    ui.colored_label(p.error,reason);
                }
            });
            ui.add_space(14.0);
            ui.horizontal_wrapped(|ui| {
                close = command(ui,"Отмена",ButtonTone::Secondary,Vec2::ZERO,p).clicked();
                if let Some((ca,_)) = &dialog.preview {
                    if command(ui,"Доверять для подписки", ButtonTone::Primary,Vec2::ZERO,p).clicked() {
                        change = Some(Some(ca.clone()));
                    }
                } else if enabled_command(ui, !busy && !dialog.path.trim().is_empty(),
                    if dialog.reading.is_some() {"Чтение…"} else {"Проверить файл"},
                    ButtonTone::Primary, Vec2::ZERO,p).clicked() {
                    dialog.read(ctx);
                }
            });
        });
        if let Some(trust) = change {
            if let Some(id) = dialog.target {
                let mut next = self.settings.clone();
                let Some(sub) = next.subscriptions.iter_mut().find(|sub| sub.id == id) else {
                    return;
                };
                if sub.source.as_ref() != Some(&dialog.source) {
                    return;
                }
                sub.additional_ca = trust;
                if self.commit(next) {
                    self.deferred_refreshes.remove(&id);
                    self.refresh_errors.remove(&id);
                    close = true;
                } else {
                    dialog.error = self.error.take();
                }
            } else {
                self.import_ca = trust;
                self.error = None;
                close = true;
            }
        }
        if !close && !response.should_close() {
            self.trust_dialog = Some(dialog);
        }
    }
}
