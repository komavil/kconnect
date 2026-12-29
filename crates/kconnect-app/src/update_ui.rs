// SPDX-License-Identifier: AGPL-3.0-or-later
//! Section « Mise à jour » : version installée, dernière version publiée, notes de version, bouton qui télécharge,
//! vérifie (SHA256SUMS) et installe ; question de consentement à la recherche automatique ; pastille de la barre
//! d'état. Logique et réseau : `update.rs`.

use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use kconnect_i18n::{tf, tr};

use crate::app::{App, View};
use crate::theme;
use crate::update::{self, Mode, Step};

/// Intervalle minimal entre deux essais automatiques après une erreur (réseau absent…).
const RETRY: Duration = Duration::from_secs(3600);

impl App {
    /// À chaque image : résultats du fil de fond, fermeture après relance, recherche automatique autorisée.
    pub(crate) fn update_tick(&mut self, ctx: &egui::Context) {
        let (checked, quit) = match self.updater.shared.lock() {
            Ok(mut s) => (s.checked_at.take(), std::mem::take(&mut s.quit)),
            Err(_) => (None, false),
        };
        if let Some(t) = checked {
            self.settings.update_last_check = t;
            if let Err(e) = self.settings.save(&self.dd) {
                self.toast(format!("{e}"), true);
            }
        }
        if quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if self.settings.update_check == Some(true) && !self.updater.busy() {
            let due = chrono::Utc::now().timestamp() - self.settings.update_last_check >= update::INTERVAL_SECS;
            let tried = self.update_last_try.is_some_and(|t| t.elapsed() < RETRY);
            if due && !tried {
                self.update_last_try = Some(Instant::now());
                self.updater.check(Some(ctx.clone()));
            }
        }
        if self.updater.busy() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    /// Version plus récente connue (pour la pastille de la barre d'état).
    pub(crate) fn update_available(&self) -> Option<String> {
        let s = self.updater.shared.lock().ok()?;
        s.release.as_ref().filter(|r| update::newer(&r.version, update::VERSION)).map(|r| r.version.clone())
    }

    /// Bandeau unique tant que l'utilisateur n'a pas répondu (aucune requête avant sa réponse).
    pub(crate) fn update_consent_bar(&mut self, ui: &mut Ui) {
        if self.settings.update_check.is_some() {
            return;
        }
        let mut answer = None;
        egui::Panel::top("update-consent").frame(egui::Frame::new().fill(theme::card()).inner_margin(egui::Margin::symmetric(14, 6))).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(tr(
                    "Rechercher les nouvelles versions de kconnect sur GitHub au démarrage puis toutes les 24 h ? Seule l'adresse api.github.com est contactée, aucune donnée n'est envoyée.",
                    "Check GitHub for new kconnect versions at startup and every 24 hours? Only api.github.com is contacted, no data is sent.",
                )).color(theme::text()));
                if ui.add(egui::Button::new(tr("Oui, rechercher", "Yes, check")).fill(theme::accent_dark())).clicked() {
                    answer = Some(true);
                }
                if ui.button(tr("Non merci", "No thanks")).clicked() {
                    answer = Some(false);
                }
            });
        });
        if let Some(a) = answer {
            self.set_update_check(a);
        }
    }

    fn set_update_check(&mut self, on: bool) {
        self.settings.update_check = Some(on);
        if let Err(e) = self.settings.save(&self.dd) {
            self.toast(format!("{e}"), true);
        }
    }

    pub(crate) fn update_view(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let (step, release, error) = match self.updater.shared.lock() {
            Ok(s) => (s.step.clone(), s.release.clone(), s.error.clone()),
            Err(_) => (Step::Idle, None, None),
        };
        let busy = self.updater.busy();
        let mode = self.update_mode;
        ui.heading(tr("Mise à jour", "Updates"));
        ui.add_space(8.0);
        let mut link: Option<String> = None;
        egui::Frame::new().fill(theme::card()).inner_margin(16.0).corner_radius(4.0).show(ui, |ui| {
            ui.set_max_width(820.0);
            egui::Grid::new("maj").num_columns(2).spacing(egui::vec2(18.0, 8.0)).show(ui, |ui| {
                ui.label(RichText::new(tr("Version installée", "Installed version")).color(theme::text_dim()));
                ui.label(RichText::new(update::VERSION).monospace());
                ui.end_row();
                ui.label(RichText::new(tr("Installation", "Installation")).color(theme::text_dim()));
                ui.label(mode.label());
                ui.end_row();
                ui.label(RichText::new(tr("Dernière version", "Latest version")).color(theme::text_dim()));
                match &release {
                    Some(r) if r.published.is_empty() => ui.label(RichText::new(&r.version).monospace()),
                    Some(r) => ui.label(RichText::new(tf!("{} (publiée le {})", "{} (released {})", r.version, r.published)).monospace()),
                    None => ui.label(RichText::new(tr("inconnue : « Rechercher maintenant »", "unknown: “Check now”")).color(theme::text_dim())),
                };
                ui.end_row();
                ui.label(RichText::new(tr("Dernière recherche", "Last check")).color(theme::text_dim()));
                let last = self.settings.update_last_check;
                let txt = if last > 0 {
                    chrono::DateTime::from_timestamp(last, 0).map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default()
                } else {
                    tr("jamais", "never").to_string()
                };
                ui.label(txt);
                ui.end_row();
            });
            ui.add_space(8.0);
            let mut auto = self.settings.update_check == Some(true);
            if ui.checkbox(&mut auto, tr("Rechercher automatiquement au démarrage puis toutes les 24 h", "Check automatically at startup and every 24 hours")).changed() {
                self.set_update_check(auto);
            }
            ui.label(RichText::new(tr(
                "Sans cette case, kconnect ne contacte GitHub que sur « Rechercher maintenant ». Aucune donnée n'est envoyée (en-tête User-Agent : kconnect/<version>).",
                "Without this box, kconnect only contacts GitHub on “Check now”. No data is sent (User-Agent header: kconnect/<version>).",
            )).size(12.0).color(theme::text_dim()));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy, egui::Button::new(tr("Rechercher maintenant", "Check now"))).clicked() {
                    self.updater.check(Some(ctx.clone()));
                }
                if step == Step::Checking {
                    ui.spinner();
                    ui.label(tr("Recherche…", "Checking…"));
                }
                if let Some(r) = &release
                    && ui.link(tr("Page de la version sur GitHub", "Release page on GitHub")).on_hover_text(&r.page).clicked() {
                        link = Some(r.page.clone());
                    }
            });
            if let Some(e) = &error {
                ui.add_space(6.0);
                ui.add(egui::Label::new(RichText::new(e).color(theme::err())).wrap());
            }
        });

        if let Some(r) = &release {
            ui.add_space(12.0);
            let newer = update::newer(&r.version, update::VERSION);
            egui::Frame::new().fill(theme::card()).inner_margin(16.0).corner_radius(4.0).show(ui, |ui| {
                ui.set_max_width(820.0);
                if !newer {
                    ui.label(RichText::new(tf!("kconnect {} est à jour.", "kconnect {} is up to date.", update::VERSION)).color(theme::ok()));
                } else {
                    ui.label(RichText::new(tf!("kconnect {} est disponible", "kconnect {} is available", r.version)).size(17.0).strong());
                    ui.add_space(6.0);
                    self.update_actions(ui, &ctx, r, mode, &step, busy, &mut link);
                }
                if !r.notes.trim().is_empty() {
                    ui.add_space(10.0);
                    theme::section(ui, tr("Notes de version", "Release notes"));
                    egui::ScrollArea::vertical().id_salt("maj-notes").max_height(320.0).auto_shrink([false, true]).show(ui, |ui| notes(ui, &r.notes));
                }
            });
        }
        if let Some(u) = link
            && let Err(e) = crate::about::ouvrir(&u) {
                self.toast(tf!("{u} : {e}", "{u}: {e}"), true);
            }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_actions(&mut self, ui: &mut Ui, ctx: &egui::Context, r: &update::Release, mode: Mode, step: &Step, busy: bool, link: &mut Option<String>) {
        let asset = update::asset_name(mode, &r.version).and_then(|n| r.asset(&n).cloned());
        if mode == Mode::Manual || asset.is_none() {
            ui.add(egui::Label::new(tr(
                "Cette copie de kconnect n'a pas été installée par le paquet .deb, l'installateur ou le zip portable : téléchargez le fichier de votre système sur la page de la version.",
                "This copy of kconnect was not installed from the .deb package, the installer or the portable zip: download the file for your system from the release page.",
            )).wrap());
            if ui.button(tr("Ouvrir la page de la version", "Open the release page")).clicked() {
                *link = Some(r.page.clone());
            }
            return;
        }
        let asset = asset.unwrap();
        let how = match mode {
            Mode::WindowsInstalled => tr("L'installateur est téléchargé, vérifié puis lancé en mode silencieux ; kconnect se ferme et la nouvelle version démarre. Fermez d'abord vos sessions en cours.", "The installer is downloaded, checked and run silently; kconnect closes and the new version starts. Close your open sessions first."),
            Mode::WindowsPortable => tr("Le zip portable est téléchargé, vérifié puis déplié dans le dossier de kconnect.exe ; le dossier kconnect-data (connexions, coffre, réglages) n'est pas touché. kconnect redémarre. Fermez d'abord vos sessions en cours.", "The portable zip is downloaded, checked and unpacked into the kconnect.exe folder; the kconnect-data folder (connections, vault, settings) is left untouched. kconnect restarts. Close your open sessions first."),
            _ => tr("Le paquet .deb est téléchargé et vérifié ; il s'installe ensuite par apt (droits administrateur). Connexions, coffre et réglages sont gardés.", "The .deb package is downloaded and checked; it is then installed by apt (administrator rights). Connections, vault and settings are kept."),
        };
        ui.add(egui::Label::new(RichText::new(how).color(theme::text_dim())).wrap());
        ui.label(RichText::new(tf!("Fichier : {} ({:.1} Mo) ; empreinte SHA-256 comparée à SHA256SUMS de la release avant installation.", "File: {} ({:.1} MB); SHA-256 compared with the release SHA256SUMS before installing.", asset.name, asset.size as f64 / 1e6)).size(12.0).color(theme::text_dim()));
        ui.add_space(6.0);
        let dir = self.dd.root.join("updates");
        match step {
            Step::Downloading => {
                let got = self.updater.got.load(std::sync::atomic::Ordering::Relaxed) as f32;
                let total = asset.size.max(1) as f32;
                ui.add(egui::ProgressBar::new((got / total).min(1.0)).show_percentage().text(tf!("Téléchargement… {:.1} / {:.1} Mo", "Downloading… {:.1} / {:.1} MB", got / 1e6, total / 1e6)));
            }
            Step::Installing => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("Installation…", "Installing…"));
                });
            }
            Step::Ready(deb) => {
                ui.label(RichText::new(tr("Paquet téléchargé et vérifié. Pour l'installer :", "Package downloaded and checked. To install it:")).color(theme::ok()));
                let cmd = update::apt_command(deb);
                ui.horizontal(|ui| {
                    ui.add(egui::Label::new(RichText::new(&cmd).monospace()).wrap());
                    if ui.button(tr("Copier la commande", "Copy the command")).clicked() {
                        ctx.copy_text(cmd.clone());
                        self.toast(tr("Commande copiée", "Command copied"), false);
                    }
                });
                if has_program("pkexec")
                    && ui.add_enabled(!busy, egui::Button::new(tr("Installer maintenant (pkexec)", "Install now (pkexec)")).fill(theme::accent_dark())).on_hover_text("pkexec apt-get install -y …").clicked() {
                        self.updater.pkexec_install(Some(ctx.clone()), deb.clone());
                    }
            }
            Step::Installed => {
                ui.label(RichText::new(tf!("kconnect {} est installé. Relancez kconnect pour l'utiliser.", "kconnect {} is installed. Restart kconnect to use it.", r.version)).color(theme::ok()));
                if ui.add(egui::Button::new(tr("Relancer kconnect", "Restart kconnect")).fill(theme::accent_dark())).clicked() {
                    match update::relaunch(std::path::Path::new("/usr/bin/kconnect")) {
                        Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(e) => self.toast(e, true),
                    }
                }
            }
            Step::Idle | Step::Checking => {
                let label = match mode {
                    Mode::Deb(_) => tr("Télécharger et vérifier", "Download and check"),
                    _ => tr("Télécharger et installer", "Download and install"),
                };
                if ui.add_enabled(!busy, egui::Button::new(RichText::new(label).strong()).fill(theme::accent_dark())).clicked() {
                    self.updater.install(Some(ctx.clone()), mode, dir);
                }
            }
        }
    }

    /// Pastille de la barre d'état : nouvelle version connue.
    pub(crate) fn update_badge(&mut self, ui: &mut Ui) {
        if let Some(v) = self.update_available() {
            ui.separator();
            let r = ui.add(egui::Label::new(RichText::new(tf!("Mise à jour {v} disponible", "Update {v} available")).size(12.0).color(theme::accent())).sense(egui::Sense::click()));
            if r.on_hover_text(tr("Ouvrir la section Mise à jour", "Open the Updates section")).clicked() {
                self.view = View::Update;
            }
        }
    }
}

/// Bloc des notes de version.
#[derive(Debug, PartialEq)]
enum Bloc {
    Titre(String),
    Puce(String),
    Texte(String),
}

/// Notes de version (Markdown simple des releases) : titres, puces et paragraphes ; les lignes coupées à la main
/// sont recollées, le gras et le code en ligne retirés, « → » (absent des polices d'egui) écrit « -> ».
fn blocs(text: &str) -> Vec<Bloc> {
    let net = |t: &str| t.replace("**", "").replace('`', "").replace('\u{2192}', "->").trim().to_string();
    let mut out: Vec<Bloc> = vec![];
    for line in text.lines() {
        let l = line.trim_end();
        let t = l.trim_start();
        if t.is_empty() {
            out.push(Bloc::Texte(String::new()));
        } else if let Some(h) = t.strip_prefix("### ").or_else(|| t.strip_prefix("## ")).or_else(|| t.strip_prefix("# ")) {
            out.push(Bloc::Titre(net(h)));
        } else if let Some(b) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
            out.push(Bloc::Puce(net(b)));
        } else {
            match out.last_mut() {
                Some(Bloc::Puce(p)) if l.starts_with(' ') => {
                    p.push(' ');
                    p.push_str(&net(t));
                }
                Some(Bloc::Texte(p)) if !p.is_empty() => {
                    p.push(' ');
                    p.push_str(&net(t));
                }
                _ => out.push(Bloc::Texte(net(t))),
            }
        }
    }
    out.retain(|b| !matches!(b, Bloc::Texte(t) if t.is_empty()));
    out
}

fn notes(ui: &mut Ui, text: &str) {
    for b in blocs(text) {
        match b {
            Bloc::Titre(h) => {
                ui.add_space(4.0);
                ui.label(RichText::new(h).strong());
            }
            Bloc::Puce(p) => {
                ui.horizontal_top(|ui| {
                    ui.label("•");
                    ui.add(egui::Label::new(p).wrap());
                });
            }
            Bloc::Texte(p) => {
                ui.add(egui::Label::new(p).wrap());
            }
        }
    }
}

fn has_program(name: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(name).is_file()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_recollees() {
        let b = blocs("kconnect 0.2.7 : **bold**\nsuite\n\n### Modifié\n- Page Ports : Source \u{2192} Destination,\n  ligne coupée\n- `deux`\n");
        assert_eq!(
            b,
            [
                Bloc::Texte("kconnect 0.2.7 : bold suite".into()),
                Bloc::Titre("Modifié".into()),
                Bloc::Puce("Page Ports : Source -> Destination, ligne coupée".into()),
                Bloc::Puce("deux".into()),
            ]
        );
    }
}
