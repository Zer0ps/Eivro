use super::design::{ButtonTone, command, enabled_command};
use super::design::{heading, modal};
use super::*;

pub(super) fn pick_file(ctx: &egui::Context, certificate: bool) -> Receiver<Option<PathBuf>> {
    let (tx, rx) = mpsc::channel();
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        let dialog = rfd::FileDialog::new();
        let path = if certificate {
            dialog
                .set_title("Выберите сертификат CA")
                .add_filter("Сертификаты", &["cer", "crt", "der", "pem"])
                .pick_file()
        } else {
            dialog.set_title("Выберите подписку или архив").pick_file()
        };
        let _ = tx.send(path);
        ctx.request_repaint();
    });
    rx
}

pub(super) fn selected_path(picker: &mut Option<Receiver<Option<PathBuf>>>) -> Option<PathBuf> {
    let selection = match picker.as_ref()?.try_recv() {
        Ok(path) => path,
        Err(mpsc::TryRecvError::Empty) => return None,
        Err(mpsc::TryRecvError::Disconnected) => None,
    };
    *picker = None;
    selection
}

impl App {
    pub(super) fn dialogs(&mut self, ctx: &egui::Context, p: Palette) {
        if self.proxy_prompt.is_some() {
            self.proxy_confirmation(ctx, p);
            return;
        }
        if self.trust_dialog.is_some() {
            self.trust_dialog(ctx, p);
            return;
        }
        if self.import_open {
            if let Some(path) = selected_path(&mut self.file_picker) {
                self.import_ca = None;
                self.start_job(path.to_string_lossy().into_owned(), None, ctx);
            }
            let busy = self.import_result.is_some() || self.file_picker.is_some();
            let mut close = false;
            let response = modal(ctx, "import-server").show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 120.0).min(480.0));
                ui.label(heading("Добавить подключение", 23.0));
                ui.label(RichText::new("Подписка, ключ сервера или файл").color(p.muted));
                ui.add_space(14.0);
                egui::ScrollArea::vertical()
                    .id_salt("import-form")
                    .max_height((ctx.content_rect().height() - 220.0).max(65.0))
                    .show(ui, |ui| {
                        let input = ui.add_enabled(
                            !busy,
                            egui::TextEdit::multiline(&mut self.import_text)
                                .id(egui::Id::new("import-input"))
                                .password(!self.import_reveal)
                                .hint_text("https://…  или  vless://…")
                                .desired_rows(5)
                                .desired_width(f32::INFINITY)
                                .margin(Vec2::new(12.0, 12.0))
                                .char_limit(eivro::MAX_IMPORT),
                        );
                        if input.changed() {
                            self.import_ca = None;
                        }
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(&mut self.import_reveal, "Показать содержимое");
                            if let Ok(source) = catalog::source_url(self.import_text.trim())
                                && enabled_command(
                                    ui,
                                    !busy,
                                    if self.import_ca.is_some() {
                                        "CA включён"
                                    } else {
                                        "Сертификат сети…"
                                    },
                                    ButtonTone::Quiet,
                                    Vec2::ZERO,
                                    p,
                                )
                                .clicked()
                            {
                                self.trust_dialog = Some(trust::TrustDialog::new(
                                    None,
                                    source,
                                    self.import_ca.clone(),
                                ));
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            if enabled_command(
                                ui,
                                !busy,
                                "Выбрать файл…",
                                ButtonTone::Secondary,
                                Vec2::ZERO,
                                p,
                            )
                            .clicked()
                            {
                                self.file_picker = Some(pick_file(ctx, false));
                            }
                            ui.label(
                                RichText::new("Ссылки, JSON, Clash YAML и архивы")
                                    .small()
                                    .color(p.muted),
                            );
                        });
                        if let Some(error) = &self.error {
                            ui.colored_label(p.error, error);
                        }
                    });
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    if enabled_command(ui, !busy, "Отмена", ButtonTone::Secondary, Vec2::ZERO, p)
                        .clicked()
                    {
                        close = true;
                    }
                    if enabled_command(
                        ui,
                        !busy && !self.import_text.trim().is_empty(),
                        if busy {
                            "Загрузка…"
                        } else {
                            "Добавить"
                        },
                        ButtonTone::Primary,
                        Vec2::new(130.0, 40.0),
                        p,
                    )
                    .clicked()
                    {
                        self.start_job(self.import_text.clone(), None, ctx);
                    }
                });
            });
            if close || (!busy && response.should_close()) {
                self.import_open = false;
                self.import_reveal = false;
                self.import_text.clear();
                self.import_ca = None;
            }
        }
        if self.delete_server {
            let response = modal(ctx, "delete-server").show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 64.0).min(380.0));
                ui.label(heading("Удалить сервер?", 22.0));
                if let Some(profile) = self.settings.selected_profile() {
                    ui.label(crate::emoji::text(&profile.name));
                }
                ui.label(
                    RichText::new(
                        "Сохранённый ключ будет удалён. Сервер из подписки \
                    может вернуться при её обновлении.",
                    )
                    .color(p.muted),
                );
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if command(ui, "Отмена", ButtonTone::Secondary, Vec2::ZERO, p).clicked() {
                        self.delete_server = false;
                    }
                    if command(ui, "Удалить сервер", ButtonTone::Danger, Vec2::ZERO, p).clicked()
                    {
                        let mut next = self.settings.clone();
                        if let Some(sub) = next.current_mut()
                            && sub.selected < sub.profiles.len()
                        {
                            sub.profiles.remove(sub.selected);
                            if sub.profiles.is_empty() {
                                sub.using_previous = false;
                            }
                            sub.selected = 0;
                        }
                        if self.commit(next) {
                            self.delete_server = false;
                            self.apply_saved_connection();
                        }
                    }
                });
            });
            if response.should_close() {
                self.delete_server = false;
            }
        }
        self.subscription_confirmation(ctx, p);
        self.rename_dialog(ctx, p);
    }

    fn subscription_confirmation(&mut self, ctx: &egui::Context, p: Palette) {
        let Some(id) = self.delete_subscription else {
            return;
        };
        let response = modal(ctx, "delete-subscription").show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 64.0).min(380.0));
            ui.label(heading("Удалить подписку?", 22.0));
            ui.label(RichText::new("Ссылка и все её серверы будут удалены.").color(p.muted));
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                if command(ui, "Отмена", ButtonTone::Secondary, Vec2::ZERO, p).clicked() {
                    self.delete_subscription = None;
                }
                if command(ui, "Удалить подписку", ButtonTone::Danger, Vec2::ZERO, p).clicked()
                {
                    let selected = self.settings.current().map(|s| s.id);
                    let mut next = self.settings.clone();
                    next.subscriptions.retain(|s| s.id != id);
                    next.selected_subscription = selected
                        .and_then(|id| next.subscriptions.iter().position(|s| s.id == id))
                        .unwrap_or(0);
                    if self.commit(next) {
                        self.retry_after.remove(&id);
                        self.refresh_errors.remove(&id);
                        self.delete_subscription = None;
                        if selected == Some(id) {
                            self.apply_saved_connection();
                        }
                    }
                }
            });
        });
        if response.should_close() {
            self.delete_subscription = None;
        }
    }

    fn proxy_confirmation(&mut self, ctx: &egui::Context, p: Palette) {
        let Some((uri, target)) = self.proxy_prompt.as_ref() else {
            return;
        };
        let Ok(parsed) = eivro::import::parse_uri(uri) else {
            self.proxy_prompt = None;
            return;
        };
        let mut accept = false;
        let mut cancel = false;
        let response = modal(ctx, "plain-proxy").show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 64.0).min(390.0));
            ui.label(heading("Прокси без шифрования", 21.0));
            let protocol = parsed.protocol.to_uppercase();
            let port = &parsed.outbound["server_port"];
            ui.label(RichText::new(format!("{protocol} · {} · порт {port}", parsed.host)).color(p.muted));
            ui.add_space(10.0);
            ui.label("В сети до прокси могут быть видны адреса, логин и пароль прокси, а также данные без HTTPS.");
            if parsed.protocol == "http" {
                ui.label("HTTP-прокси пропускает только TCP.");
            }
            ui.add_space(14.0);
            ui.horizontal_wrapped(|ui| {
                cancel = command(ui, "Отмена",ButtonTone::Secondary,Vec2::ZERO,p).clicked();
                accept = command(ui, "Подключиться",ButtonTone::Primary,Vec2::ZERO,p).clicked();
            });
        });
        if cancel || response.should_close() {
            self.proxy_prompt = None;
        } else if accept {
            let target = *target;
            let uri = uri.clone();
            self.proxy_prompt = None;
            if let Some(id) = target {
                let found = self
                    .settings
                    .subscriptions
                    .iter()
                    .enumerate()
                    .find_map(|(si, s)| {
                        if s.id != id {
                            return None;
                        }
                        s.profiles
                            .iter()
                            .position(|p| p.uri == uri)
                            .map(|pi| (si, pi))
                    });
                if let Some((si, pi)) = found
                    && self.want_connected
                {
                    let old = self.proxy_consent.replace(uri);
                    if !self.select_catalog_profile(si, pi) {
                        self.proxy_consent = old;
                    }
                    return;
                }
            } else if !self.want_connected
                && self.session.is_none()
                && self
                    .settings
                    .selected_profile()
                    .is_some_and(|p| p.uri == uri)
            {
                self.proxy_consent = Some(uri);
                self.connect(ctx);
                if !self.want_connected {
                    self.proxy_consent = None;
                }
                return;
            }
            self.error = Some("Подключение изменилось. Выберите сервер ещё раз.".into());
        }
    }

    fn rename_dialog(&mut self, ctx: &egui::Context, p: Palette) {
        let Some((id, mut name)) = self.rename_subscription.take() else {
            return;
        };
        let mut close = false;
        let response = modal(ctx, "rename-subscription").show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 64.0).min(360.0));
            ui.label(heading("Название подписки", 22.0));
            ui.add_space(12.0);
            ui.add(
                egui::TextEdit::singleline(&mut name)
                    .char_limit(80)
                    .desired_width(f32::INFINITY)
                    .margin(Vec2::new(12.0, 10.0)),
            );
            ui.add_space(16.0);
            ui.horizontal(|ui| {
                if command(ui, "Отмена", ButtonTone::Secondary, Vec2::ZERO, p).clicked() {
                    close = true;
                }
                if enabled_command(
                    ui,
                    !name.trim().is_empty(),
                    "Сохранить",
                    ButtonTone::Primary,
                    Vec2::ZERO,
                    p,
                )
                .clicked()
                {
                    let mut next = self.settings.clone();
                    if let Some(sub) = next.subscriptions.iter_mut().find(|s| s.id == id) {
                        sub.name = name.trim().into();
                        close = self.commit(next);
                    } else {
                        close = true;
                    }
                }
            });
        });
        if !close && !response.should_close() {
            self.rename_subscription = Some((id, name));
        }
    }
}
