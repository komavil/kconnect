//! Application kconnect : état global, navigation, arbre des connexions, onglets,
//! gestionnaires de clés et d'identifiants, import, réglages, coffre.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use kconnect_core::import::{self, ImportReport};
use kconnect_core::keys::{self, ExportFormat, KeyKind};
use kconnect_core::model::{Connection, CredRef, Credential, Folder, Forward, ForwardKind, KeyEntry, Protocol, Proxy, ProxyKind, Store};
use kconnect_core::passgen::{self, PassgenOptions};
use kconnect_core::paths::{DataDir, SecretBackendKind, Settings};
use kconnect_core::secrets::{Secrets, key_secret_id};
use kconnect_net::agent::AgentHub;
use kconnect_net::ssh::{HostKeyDecision, HostKeyPrompt};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::session::{self, Answers, Need};
use crate::files_tab::FilesTab;
use crate::rdp_tab::RdpTab;
use crate::tabs::Tab;
use crate::term_tab::{Status, TermTab};
use crate::theme;
use kconnect_i18n::{tf, tr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Sessions,
    Keys,
    Credentials,
    Import,
    Settings,
    Ports,
    Update,
    About,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sel {
    Folder(Uuid),
    Conn(Uuid),
}

pub struct ConnEditor {
    pub conn: Connection,
    pub is_new: bool,
    pub fw_text: String,
}

pub struct FolderEditor {
    pub folder: Folder,
    pub is_new: bool,
}

pub struct PendingPrompt {
    pub conn: Uuid,
    pub need: Need,
    pub answers: Answers,
    pub input: String,
    pub remember: bool,
}

#[derive(Default)]
pub struct KeyForm {
    pub kind_idx: usize,
    pub name: String,
    pub comment: String,
    pub import_path: String,
    pub import_pass: String,
    pub export_path: String,
    pub export_pass: String,
    pub export_fmt: usize,
    pub new_pass: String,
    pub old_pass: String,
    pub deploy_conn: Option<Uuid>,
    pub selected: Option<Uuid>,
}

#[derive(Default)]
pub struct CredForm {
    pub selected: Option<Uuid>,
    pub name: String,
    pub username: String,
    pub password: String,
    pub show: bool,
    pub key: Option<Uuid>,
    pub pgen: PassgenOptionsUi,
}

#[derive(Default)]
pub struct PassgenOptionsUi(pub PassgenOptions);

#[derive(Default)]
pub struct ImportForm {
    pub kind: usize,
    pub path: String,
    pub report: Option<ImportReport>,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct LockForm {
    pub password: String,
    pub confirm: String,
    pub error: Option<String>,
}

/// Session du client Pangolin (une par application).
pub struct PangolinState {
    pub handle: kconnect_pangolin::PangolinHandle,
    pub status: String,
    pub connected: bool,
    pub tunnel_ip: String,
    pub sites: Vec<kconnect_pangolin::SiteInfo>,
    pub up: Vec<i64>,
    /// Mandataire SOCKS5 local ouvert après la connexion.
    pub socks: Option<std::net::SocketAddr>,
    pending_socks: Option<tokio::sync::oneshot::Receiver<Result<std::net::SocketAddr, String>>>,
}

#[derive(Default)]
pub struct SettingsForm {
    pub pangolin_secret: String,
    pub export_path: String,
    pub export_pass: String,
    pub import_path: String,
    pub import_pass: String,
    pub new_master: String,
}

pub struct App {
    pub dd: DataDir,
    pub settings: Settings,
    pub store: Store,
    pub secrets: Secrets,
    pub rt: tokio::runtime::Handle,
    pub agent: AgentHub,
    pub view: View,
    pub tabs: Vec<Tab>,
    pub active_tab: usize,
    pub sel: Option<Sel>,
    pub filter: String,
    pub conn_editor: Option<ConnEditor>,
    pub folder_editor: Option<FolderEditor>,
    pub prompt: Option<PendingPrompt>,
    pub hostkey_tx: mpsc::UnboundedSender<HostKeyPrompt>,
    hostkey_rx: mpsc::UnboundedReceiver<HostKeyPrompt>,
    pub hostkeys: VecDeque<HostKeyPrompt>,
    pub toasts: Vec<(String, Instant, bool)>,
    pub lock: LockForm,
    pub keyf: KeyForm,
    pub credf: CredForm,
    pub importf: ImportForm,
    pub setf: SettingsForm,
    /// Sauvegarde de l'application (Paramètres › Sauvegarde de l'application).
    pub backupf: crate::backup_ui::BackupUi,
    pub last_activity: Instant,
    pub pending_deploys: Vec<(String, tokio::sync::oneshot::Receiver<Result<bool, String>>)>,
    pub pangolin: Option<PangolinState>,
    /// Décodeur H.264 RDP disponible (calculé à la première ouverture des Paramètres).
    pub h264_backend: Option<String>,
    /// Panneau des connexions (état déplié, focus, menus) : `tree.rs`.
    pub tree: crate::tree::TreeUi,
    /// Mise à jour depuis les releases GitHub : `update.rs`.
    pub updater: crate::update::Updater,
    pub update_mode: crate::update::Mode,
    pub(crate) update_last_try: Option<Instant>,
    theme_applied: bool,
    fullscreen_applied: bool,
}

impl App {
    pub fn new(dd: DataDir, rt: tokio::runtime::Handle) -> Self {
        let _ = dd.ensure();
        let settings = Settings::load(&dd);
        kconnect_i18n::set(settings.language.resolve());
        let store = Store::load(&dd.connections()).unwrap_or_default();
        let secrets = crate::backup_ui::new_secrets(&dd, &settings);
        let agent = {
            let _g = rt.enter();
            AgentHub::start()
        };
        let (hostkey_tx, hostkey_rx) = mpsc::unbounded_channel();
        let tree = crate::tree::TreeUi::load(&dd.ui_state(), &store);
        let update_mode = crate::update::current_mode(dd.is_portable());
        Self {
            dd,
            settings,
            store,
            secrets,
            rt,
            agent,
            view: View::Sessions,
            tabs: vec![],
            active_tab: 0,
            sel: None,
            filter: String::new(),
            conn_editor: None,
            folder_editor: None,
            prompt: None,
            hostkey_tx,
            hostkey_rx,
            hostkeys: VecDeque::new(),
            toasts: vec![],
            lock: LockForm::default(),
            keyf: KeyForm::default(),
            credf: CredForm::default(),
            importf: ImportForm::default(),
            setf: SettingsForm::default(),
            backupf: Default::default(),
            last_activity: Instant::now(),
            pending_deploys: vec![],
            pangolin: None,
            h264_backend: None,
            tree,
            updater: Default::default(),
            update_mode,
            update_last_try: None,
            theme_applied: false,
            fullscreen_applied: false,
        }
    }

    /// Recopie la page Ports complète (docs/ports.html) dans le dossier de données et l'ouvre dans le navigateur.
    fn open_ports_page(&mut self) {
        let dir = self.dd.ui_state().parent().map(std::path::Path::to_path_buf).unwrap_or_default();
        match crate::about::ecrire_page_html(&dir).and_then(|p| crate::about::ouvrir(&p.to_string_lossy()).map(|_| p)) {
            Ok(p) => self.toast(tf!("Page ouverte : {}", "Page opened: {}", p.display()), false),
            Err(e) => self.toast(tf!("Page Ports : {e}", "Ports page: {e}"), true),
        }
    }

    /// Bascule FR/EN des pages Ports et À propos : change la langue de toute l'interface et l'enregistre.
    fn set_language_en(&mut self, en: bool) {
        if en == kconnect_i18n::is_en() {
            return;
        }
        use kconnect_core::paths::LanguageChoice;
        self.settings.language = if en { LanguageChoice::En } else { LanguageChoice::Fr };
        kconnect_i18n::set(self.settings.language.resolve());
        self.h264_backend = None; // libellé du décodeur recalculé dans la nouvelle langue
        if let Err(e) = self.settings.save(&self.dd) {
            self.toast(format!("{e}"), true);
        }
    }

    pub fn toast(&mut self, msg: impl Into<String>, err: bool) {
        self.toasts.push((msg.into(), Instant::now(), err));
    }

    pub fn save_store(&mut self) {
        if let Err(e) = self.store.save(&self.dd.connections()) {
            self.toast(tf!("Enregistrement impossible : {e}", "Cannot save: {e}"), true);
        }
    }

    fn vault_locked(&self) -> bool {
        matches!(&self.secrets, Secrets::Vault(v) if !v.is_unlocked())
    }

    // ------------------------------------------------------------ frame ---

    pub fn frame(&mut self, ui: &mut Ui) {
        self.frame_inner(ui);
        // onglet Web : la vue native (autre processus) passe au-dessus d'egui ; masquée si
        // l'onglet n'a pas été dessiné ou si une fenêtre modale est ouverte
        #[cfg(feature = "web")]
        {
            let modal = self.prompt.is_some() || !self.hostkeys.is_empty();
            for t in &mut self.tabs {
                if let Some(w) = t.as_web_mut() {
                    if modal {
                        w.hide_this_frame();
                    }
                    w.end_frame();
                }
            }
        }
    }

    fn frame_inner(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        // thème : réglage Auto / Clair / Sombre ; en Auto, le thème du système est relu à chaque image (eframe le met
        // à jour quand le système bascule), d'où le suivi en direct sans redémarrage
        let dark = theme::resolve(self.settings.theme, ctx.system_theme());
        if !self.theme_applied || dark != theme::is_dark() {
            theme::apply(&ctx, self.settings.terminal_font_size, dark);
            self.theme_applied = true;
        }
        // activité utilisateur -> repousse le verrouillage automatique
        if ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving()) {
            self.last_activity = Instant::now();
            if let Secrets::Vault(v) = &mut self.secrets
                && v.is_unlocked() {
                    v.touch();
                }
        }
        if let Secrets::Vault(v) = &mut self.secrets
            && v.tick(Instant::now()) {
                self.toasts.push((tr("Coffre verrouillé après inactivité", "Vault locked after inactivity").into(), Instant::now(), false));
            }
        while let Ok(p) = self.hostkey_rx.try_recv() {
            self.hostkeys.push_back(p);
        }
        let mut done = vec![];
        for (i, (name, rx)) in self.pending_deploys.iter_mut().enumerate() {
            match rx.try_recv() {
                Ok(Ok(true)) => done.push((i, tf!("Clé déployée sur {name}", "Key deployed to {name}"), false)),
                Ok(Ok(false)) => done.push((i, tf!("Clé déjà présente sur {name}", "Key already present on {name}"), false)),
                Ok(Err(e)) => done.push((i, tf!("Déploiement sur {name} : {e}", "Deploying to {name}: {e}"), true)),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                Err(_) => done.push((i, tf!("Déploiement sur {name} interrompu", "Deployment to {name} interrupted"), true)),
            }
        }
        for (i, msg, err) in done.into_iter().rev() {
            self.pending_deploys.remove(i);
            self.toast(msg, err);
        }
        self.poll_pangolin();
        self.update_tick(&ctx);
        // sauvegarde de l'application : résultats en fond, sauvegardes planifiées (coffre déverrouillé)
        let unlocked = !self.vault_locked();
        self.backup_tick(unlocked);
        let mut any = self.backupf.busy() || !self.pending_deploys.is_empty() || self.pangolin.as_ref().is_some_and(|p| !p.connected || p.socks.is_none());
        for t in &mut self.tabs {
            any |= t.poll();
        }
        let connecting = self.tabs.iter().any(|t| *t.status() == Status::Connecting);
        if any || connecting || !self.hostkeys.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(30));
        } else {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        // plein écran RDP : seule l'image distante occupe la fenêtre
        let fs = self.view == View::Sessions && !self.vault_locked() && self.tabs.get(self.active_tab).and_then(|t| t.as_rdp()).is_some_and(|r| r.fullscreen);
        if fs != self.fullscreen_applied {
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(fs));
            self.fullscreen_applied = fs;
        }
        if fs {
            let i = self.active_tab;
            egui::CentralPanel::default().frame(egui::Frame::new().fill(egui::Color32::BLACK)).show(ui, |ui| self.tabs[i].ui(ui));
            self.prompt_modal(&ctx);
            self.toasts_ui(&ctx);
            return;
        }
        self.header(ui);
        if self.vault_locked() {
            self.lock_screen(ui);
            self.toasts_ui(&ctx);
            return;
        }
        self.status_bar(ui);
        self.update_consent_bar(ui);
        match self.view {
            View::Sessions => {
                egui::Panel::left("tree").resizable(true).default_size(280.0).frame(egui::Frame::new().fill(theme::nav()).inner_margin(8.0)).show(ui, |ui| self.tree(ui));
                egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::panel())).show(ui, |ui| self.sessions_area(ui));
            }
            View::Keys => {
                egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::panel()).inner_margin(16.0)).show(ui, |ui| {
                    // défilement : la vue dépasse la fenêtre par défaut (1280 × 800) et la taille minimale (800 × 500)
                    egui::ScrollArea::vertical().id_salt("v-keys").auto_shrink([false, false]).show(ui, |ui| self.keys_view(ui));
                });
            }
            View::Credentials => {
                egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::panel()).inner_margin(16.0)).show(ui, |ui| {
                    // défilement : la vue dépasse la fenêtre par défaut (1280 × 800) et la taille minimale (800 × 500)
                    egui::ScrollArea::vertical().id_salt("v-creds").auto_shrink([false, false]).show(ui, |ui| self.creds_view(ui));
                });
            }
            View::Import => {
                egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::panel()).inner_margin(16.0)).show(ui, |ui| {
                    // défilement : la vue dépasse la fenêtre par défaut (1280 × 800) et la taille minimale (800 × 500)
                    egui::ScrollArea::vertical().id_salt("v-import").auto_shrink([false, false]).show(ui, |ui| self.import_view(ui));
                });
            }
            View::Settings => {
                egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::panel()).inner_margin(16.0)).show(ui, |ui| {
                    // défilement : la vue dépasse la fenêtre par défaut (1280 × 800) et la taille minimale (800 × 500)
                    egui::ScrollArea::vertical().id_salt("v-settings").auto_shrink([false, false]).show(ui, |ui| self.settings_view(ui));
                });
            }
            View::Ports => {
                let mut action = None;
                egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::panel()).inner_margin(16.0)).show(ui, |ui| {
                    let mut en = kconnect_i18n::is_en();
                    action = crate::about::ports_view(ui, &mut en);
                    self.set_language_en(en);
                });
                match action {
                    Some(crate::about::PortsAction::PageComplete) => self.open_ports_page(),
                    Some(crate::about::PortsAction::Lien(url)) => {
                        if let Err(e) = crate::about::ouvrir(url) {
                            self.toast(tf!("{url} : {e}", "{url}: {e}"), true);
                        }
                    }
                    None => {}
                }
            }
            View::Update => {
                egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::panel()).inner_margin(16.0)).show(ui, |ui| {
                    egui::ScrollArea::vertical().id_salt("v-update").auto_shrink([false, false]).show(ui, |ui| self.update_view(ui));
                });
            }
            View::About => {
                let mut lien = None;
                egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::panel()).inner_margin(16.0)).show(ui, |ui| {
                    let mut en = kconnect_i18n::is_en();
                    lien = crate::about::apropos_view(ui, &mut en);
                    self.set_language_en(en);
                });
                if let Some(url) = lien
                    && let Err(e) = crate::about::ouvrir(url) {
                        self.toast(tf!("{url} : {e}", "{url}: {e}")
, true);
                    }
            }
        }
        self.conn_editor_window(&ctx);
        self.folder_editor_window(&ctx);
        self.prompt_modal(&ctx);
        self.hostkey_modal(&ctx);
        self.toasts_ui(&ctx);
        self.shortcuts(&ctx);
    }

    fn shortcuts(&mut self, ctx: &egui::Context) {
        let typing_in_term = self.view == View::Sessions && self.tabs.get(self.active_tab).and_then(|t| t.as_term()).is_some_and(|t| t.has_focus);
        let (new_conn, close_tab, next_tab) = ctx.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::CTRL | egui::Modifiers::SHIFT, egui::Key::N),
                i.consume_key(egui::Modifiers::CTRL | egui::Modifiers::SHIFT, egui::Key::W),
                i.consume_key(egui::Modifiers::CTRL, egui::Key::PageDown),
            )
        });
        let _ = typing_in_term;
        if new_conn {
            self.new_connection(None);
        }
        if close_tab && !self.tabs.is_empty() {
            let i = self.active_tab.min(self.tabs.len() - 1);
            self.tabs[i].close();
            self.tabs.remove(i);
            self.active_tab = self.active_tab.saturating_sub(1);
        }
        if next_tab && !self.tabs.is_empty() {
            self.active_tab = (self.active_tab + 1) % self.tabs.len();
        }
    }

    fn header(&mut self, ui: &mut Ui) {
        egui::Panel::top("header").exact_size(44.0).frame(egui::Frame::new().fill(theme::header()).inner_margin(egui::Margin::symmetric(14, 8))).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                ui.label(RichText::new("kconnect").size(19.0).strong().color(theme::text()));
                ui.add_space(6.0);
                ui.label(RichText::new("SSH · SFTP · FTP · RDP").size(12.0).color(theme::text_dim()));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Secrets::Vault(v) = &mut self.secrets
                        && v.is_unlocked() && ui.button(tr("Verrouiller", "Lock")).on_hover_text(tr("Verrouiller le coffre maintenant", "Lock the vault now")).clicked() {
                            v.lock();
                        }
                    let mode = if self.dd.is_portable() { tr("mode portable", "portable mode") } else { tr("mode installé", "installed mode") };
                    ui.label(RichText::new(mode).size(12.0).color(theme::text_dim()));
                });
            });
        });
        if self.vault_locked() {
            return;
        }
        egui::Panel::top("nav").exact_size(36.0).frame(egui::Frame::new().fill(theme::nav()).inner_margin(egui::Margin::symmetric(10, 4))).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                for (v, label) in [
                    (View::Sessions, "Sessions"),
                    (View::Keys, tr("Clés SSH", "SSH keys")),
                    (View::Credentials, tr("Identifiants", "Credentials")),
                    (View::Import, tr("Importer", "Import")),
                    (View::Settings, tr("Paramètres", "Settings")),
                    (View::Ports, "Ports"),
                    (View::Update, tr("Mise à jour", "Updates")),
                    (View::About, tr("À propos", "About")),
                ] {
                    let selected = self.view == v;
                    let text = RichText::new(label).color(if selected { theme::text() } else { theme::text_dim() });
                    let r = ui.add(egui::Button::new(text).frame(false));
                    if selected {
                        let rect = r.rect;
                        ui.painter().line_segment([rect.left_bottom() + egui::vec2(0.0, 3.0), rect.right_bottom() + egui::vec2(0.0, 3.0)], egui::Stroke::new(2.0, theme::accent()));
                    }
                    if r.clicked() {
                        self.view = v;
                    }
                    ui.add_space(12.0);
                }
            });
        });
    }

    fn status_bar(&mut self, ui: &mut Ui) {
        egui::Panel::bottom("status").exact_size(24.0).frame(egui::Frame::new().fill(theme::header()).inner_margin(egui::Margin::symmetric(10, 3))).show(ui, |ui| {
            ui.horizontal_centered(|ui| {
                let backend = match &self.secrets {
                    Secrets::Vault(_) => tr("coffre chiffré", "encrypted vault"),
                    Secrets::Keyring => tr("trousseau système", "system keyring"),
                };
                ui.label(RichText::new(tf!("Données : {}", "Data: {}", self.dd.root.display())).size(12.0).color(theme::text_dim()));
                ui.separator();
                ui.label(RichText::new(tf!("Secrets : {backend}", "Secrets: {backend}")).size(12.0).color(theme::text_dim()));
                ui.separator();
                let n = self.agent.keys().len();
                ui.label(RichText::new(tf!("Agent : {n} clé(s)", "Agent: {n} key(s)")).size(12.0).color(theme::text_dim()));
                ui.separator();
                ui.label(RichText::new(tf!("{} connexion(s)", "{} connection(s)", self.store.connections.len())).size(12.0).color(theme::text_dim()));
                if let Some((t, err)) = self.backup_status_short() {
                    ui.separator();
                    ui.label(RichText::new(t).size(12.0).color(if err { theme::err() } else { theme::text_dim() }));
                }
                self.update_badge(ui);
            });
        });
    }

    // ------------------------------------------------------------ coffre ---

    fn lock_screen(&mut self, ui: &mut Ui) {
        let Secrets::Vault(v) = &self.secrets else { return };
        let exists = v.exists();
        let mut action = None;
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::panel())).show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(80.0);
                egui::Frame::new().fill(theme::card()).inner_margin(24.0).corner_radius(4.0).show(ui, |ui| {
                    ui.set_width(380.0);
                    if exists {
                        ui.heading(tr("Coffre verrouillé", "Vault locked"));
                        ui.label(RichText::new(tr("Saisissez le mot de passe maître.", "Enter the master password.")).color(theme::text_dim()));
                    } else {
                        ui.heading(tr("Nouveau coffre chiffré", "New encrypted vault"));
                        ui.label(RichText::new(tr("Le coffre chiffre mots de passe et clés (Argon2id + XChaCha20-Poly1305). Le mot de passe maître n'est enregistré nulle part : en cas de perte, le coffre est irrécupérable.", "The vault encrypts passwords and keys (Argon2id + XChaCha20-Poly1305). The master password is stored nowhere: if you lose it, the vault cannot be recovered.")).color(theme::text_dim()));
                    }
                    ui.add_space(10.0);
                    let r = ui.add(egui::TextEdit::singleline(&mut self.lock.password).password(true).hint_text(tr("Mot de passe maître", "Master password")).desired_width(f32::INFINITY));
                    if !exists {
                        ui.add(egui::TextEdit::singleline(&mut self.lock.confirm).password(true).hint_text(tr("Confirmation", "Confirm")).desired_width(f32::INFINITY));
                    }
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if !r.has_focus() && self.lock.password.is_empty() {
                        r.request_focus();
                    }
                    if let Some(e) = &self.lock.error {
                        ui.colored_label(theme::err(), e);
                    }
                    // après une restauration : bilan affiché ici, le coffre restauré attend son mot de passe maître
                    if exists && let Some((m, err)) = &self.backupf.message {
                        ui.label(RichText::new(m).size(12.0).color(if *err { theme::err() } else { theme::ok() }));
                    }
                    ui.add_space(6.0);
                    let label = if exists { tr("Déverrouiller", "Unlock") } else { tr("Créer le coffre", "Create vault") };
                    if ui.add(egui::Button::new(label).fill(theme::accent_dark())).clicked() || enter {
                        action = Some(exists);
                    }
                });
                if !exists {
                    // nouveau poste : restaurer une sauvegarde de l'application au lieu de créer un coffre vide
                    ui.add_space(12.0);
                    egui::Frame::new().fill(theme::card()).inner_margin(16.0).corner_radius(4.0).show(ui, |ui| {
                        ui.set_width(380.0);
                        egui::CollapsingHeader::new(tr("Restaurer une sauvegarde de l'application", "Restore an application backup")).id_salt("lock-restore").show(ui, |ui| {
                            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| self.restore_ui(ui, false));
                        });
                    });
                }
            });
        });
        let Secrets::Vault(v) = &mut self.secrets else { return };
        if let Some(exists) = action {
            let pw = std::mem::take(&mut self.lock.password);
            if exists {
                match v.unlock(&pw) {
                    Ok(()) => self.lock.error = None,
                    Err(e) => self.lock.error = Some(e.to_string()),
                }
            } else if pw.chars().count() < 8 {
                self.lock.error = Some(tr("8 caractères minimum", "8 characters minimum").into());
            } else if pw != self.lock.confirm {
                self.lock.error = Some(tr("Les deux saisies diffèrent", "The two entries do not match").into());
            } else {
                match v.create(&pw) {
                    Ok(()) => self.lock.error = None,
                    Err(e) => self.lock.error = Some(e.to_string()),
                }
            }
            self.lock.confirm.clear();
        }
    }

    // ------------------------------------------------------------- arbre ---

    pub(crate) fn current_folder(&self) -> Option<Uuid> {
        match self.sel {
            Some(Sel::Folder(f)) => Some(f),
            Some(Sel::Conn(c)) => self.store.connection(c).and_then(|c| c.folder),
            None => None,
        }
    }

    pub(crate) fn apply_tree_action(&mut self, a: TreeAction) {
        match a {
            TreeAction::Select(s) => self.sel = Some(s),
            TreeAction::Open(id) => self.open_connection(id, Answers::default()),
            TreeAction::Edit(id) => {
                if let Some(c) = self.store.connection(id).cloned() {
                    let fw_text = forwards_to_text(&c.ssh.forwards);
                    self.conn_editor = Some(ConnEditor { conn: c, is_new: false, fw_text });
                }
            }
            TreeAction::Duplicate(id) => {
                if let Some(mut c) = self.store.connection(id).cloned() {
                    c.id = Uuid::new_v4();
                    c.name = tf!("{} (copie)", "{} (copy)", c.name);
                    self.store.connections.push(c);
                    self.save_store();
                }
            }
            TreeAction::Delete(id) => {
                self.store.connections.retain(|c| c.id != id);
                if self.sel == Some(Sel::Conn(id)) {
                    self.sel = None;
                }
                self.save_store();
            }
            TreeAction::AskDelete(s) => self.tree.confirm_delete = Some(s),
            TreeAction::Toggle(f) => {
                let open = !self.tree.expanded.contains(&f);
                self.set_expanded(f, open);
            }
            TreeAction::SetExpanded(f, open) => self.set_expanded(f, open),
            TreeAction::ExpandAll(open) => self.expand_all(open),
            TreeAction::NewConn(f) => self.new_connection(f),
            TreeAction::NewFolder(parent) => {
                self.folder_editor = Some(FolderEditor {
                    folder: Folder { id: Uuid::new_v4(), name: tr("Nouveau dossier", "New folder").into(), parent, credential: CredRef::Inherit, key: None },
                    is_new: true,
                })
            }
            TreeAction::EditFolder(id) => {
                if let Some(f) = self.store.folder(id).cloned() {
                    self.folder_editor = Some(FolderEditor { folder: f, is_new: false });
                }
            }
            TreeAction::DeleteFolder(id) => {
                self.store.remove_folder(id);
                if self.sel == Some(Sel::Folder(id)) {
                    self.sel = None;
                }
                if self.tree.expanded.remove(&id) {
                    self.save_tree_state();
                }
                self.save_store();
            }
            TreeAction::Move(item, dest) => {
                match item {
                    DragItem::Conn(c) => {
                        if let Some(c) = self.store.connection_mut(c) {
                            c.folder = dest;
                        }
                    }
                    DragItem::Folder(f) => {
                        if Some(f) != dest && self.store.can_move_folder(f, dest)
                            && let Some(fo) = self.store.folders.iter_mut().find(|x| x.id == f) {
                                fo.parent = dest;
                            }
                    }
                }
                self.save_store();
            }
        }
    }

    pub fn new_connection(&mut self, folder: Option<Uuid>) {
        let mut c = Connection::new(tr("nouvelle connexion", "new connection"), Protocol::Ssh, "");
        c.folder = folder;
        self.conn_editor = Some(ConnEditor { conn: c, is_new: true, fw_text: String::new() });
    }

    // ------------------------------------------------------- connexions ---

    pub fn open_connection(&mut self, id: Uuid, answers: Answers) {
        let Some(mut conn) = self.store.connection(id).cloned() else { return };
        self.view = View::Sessions;
        let socks = match self.pangolin_socks(&conn) {
            Ok(s) => s,
            Err(e) => {
                self.toast(e, true);
                return;
            }
        };
        if let Some(a) = socks {
            if matches!(conn.protocol, Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit | Protocol::Web) {
                self.toast(tf!("{} : « via Pangolin » vaut pour SSH, SFTP, Telnet et RDP (FTP ouvre d'autres connexions de données)", "{}: \"via Pangolin\" applies to SSH, SFTP, Telnet and RDP (FTP opens other data connections)", conn.name), true);
                return;
            }
            // le vrai nom d'hôte reste la cible (clés d'hôte et certificats inchangés)
            conn.proxy = Some(Proxy { kind: ProxyKind::Socks5, host: a.ip().to_string(), port: a.port(), username: String::new() });
        }
        if conn.protocol.is_file_transfer() {
            self.open_files(conn, answers);
            return;
        }
        if conn.protocol == Protocol::Rdp {
            match session::prepare_rdp(&self.store, &mut self.secrets, &conn, &answers, self.dd.known_certs()) {
                Ok(mut cfg) => {
                    cfg.socks = socks;
                    let tab = RdpTab::new(&conn.name, Some(id), self.rt.clone(), cfg, conn.rdp.fullscreen, conn.rdp.dynamic_resize);
                    self.tabs.push(Tab::Rdp(Box::new(tab)));
                    self.active_tab = self.tabs.len() - 1;
                }
                Err(need) => self.prompt = Some(PendingPrompt { conn: id, need, answers, input: String::new(), remember: false }),
            }
            return;
        }
        if conn.protocol == Protocol::Web {
            #[cfg(feature = "web")]
            {
                let url = crate::web_tab::connection_url(&conn.host, conn.port);
                let data = Some(self.dd.root.join("webview"));
                self.tabs.push(Tab::Web(Box::new(crate::web_tab::WebTab::new(&conn.name, Some(id), &url, data))));
                self.active_tab = self.tabs.len() - 1;
            }
            #[cfg(not(feature = "web"))]
            self.toast(tr("Onglet Web : cette version de kconnect est construite sans l'onglet Web (fonction « web »)", "Web tab: this build of kconnect was compiled without the Web tab (\"web\" feature)").to_string(), true);
            return;
        }
        if !session::is_terminal(conn.protocol) {
            self.toast(tf!("{} : protocole non pris en charge par cette version", "{}: protocol not supported by this version", conn.protocol.label()), false);
            return;
        }
        let (cols, rows) = self.tabs.get(self.active_tab).and_then(|t| t.as_term()).map(|t| t.term.size()).unwrap_or((120, 32));
        if conn.protocol == Protocol::Telnet {
            let mut tab = TermTab::new(&conn.name, Some(id), self.settings.scrollback_lines, self.settings.terminal_font_size);
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.rt.spawn(async move {
                let _ = tx.send(session::connect_telnet(conn, cols as u16, rows as u16).await);
            });
            tab.pending = Some(rx);
            self.tabs.push(Tab::Term(tab));
            self.active_tab = self.tabs.len() - 1;
            return;
        }
        match session::prepare(&self.store, &mut self.secrets, &conn, &answers, Some(&self.agent), self.dd.known_hosts(), self.hostkey_tx.clone()) {
            Ok(p) => {
                let mut tab = TermTab::new(&conn.name, Some(id), self.settings.scrollback_lines, self.settings.terminal_font_size);
                tab.term.feed(tf!("\x1b[36mConnexion à {}@{}:{}…\x1b[0m\r\n", "\x1b[36mConnecting to {}@{}:{}…\x1b[0m\r\n", p.target.username, conn.host, conn.port).as_bytes());
                let (tx, rx) = tokio::sync::oneshot::channel();
                self.rt.spawn(async move {
                    let _ = tx.send(session::connect_ssh(p.target, conn, cols as u32, rows as u32).await);
                });
                tab.pending = Some(rx);
                self.tabs.push(Tab::Term(tab));
                self.active_tab = self.tabs.len() - 1;
            }
            Err(need) => {
                self.prompt = Some(PendingPrompt { conn: id, need, answers, input: String::new(), remember: false });
            }
        }
    }

    fn open_files(&mut self, conn: Connection, answers: Answers) {
        let id = conn.id;
        let known_certs = self.dd.known_certs();
        let r = if conn.protocol == Protocol::Sftp {
            session::prepare(&self.store, &mut self.secrets, &conn, &answers, Some(&self.agent), self.dd.known_hosts(), self.hostkey_tx.clone())
                .map(|p| FilesTab::sftp(&conn.name, Some(id), self.rt.clone(), p.target, known_certs))
        } else {
            session::prepare_ftp(&self.store, &mut self.secrets, &conn, &answers, known_certs.clone()).map(|t| FilesTab::ftp(&conn.name, Some(id), self.rt.clone(), t, known_certs))
        };
        match r {
            Ok(mut tab) => {
                if !conn.ftp.local_dir.is_empty() && std::path::Path::new(&conn.ftp.local_dir).is_dir() {
                    tab.set_local_dir(conn.ftp.local_dir.clone().into());
                }
                if !conn.ftp.remote_dir.is_empty() {
                    tab.start_remote = Some(conn.ftp.remote_dir.clone());
                }
                self.tabs.push(Tab::Files(Box::new(tab)));
                self.active_tab = self.tabs.len() - 1;
            }
            Err(need) => self.prompt = Some(PendingPrompt { conn: id, need, answers, input: String::new(), remember: false }),
        }
    }

    /// Ouvre un panneau SFTP sur la session SSH de l'onglet terminal `i`.
    pub fn open_sftp_from_tab(&mut self, i: usize) {
        let Some(t) = self.tabs.get(i).and_then(|t| t.as_term()) else { return };
        let Some(s) = t.session() else { return };
        let tab = FilesTab::from_session(&t.title, t.conn_id, self.rt.clone(), s, self.dd.known_certs());
        self.tabs.push(Tab::Files(Box::new(tab)));
        self.active_tab = self.tabs.len() - 1;
    }

    fn sessions_area(&mut self, ui: &mut Ui) {
        if self.tabs.is_empty() {
            self.welcome(ui);
            return;
        }
        self.active_tab = self.active_tab.min(self.tabs.len() - 1);
        let mut close = None;
        egui::Frame::new().fill(theme::nav()).inner_margin(egui::Margin::symmetric(6, 4)).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                for (i, t) in self.tabs.iter().enumerate() {
                    let dot = match t.status() {
                        Status::Connecting => theme::warn(),
                        Status::Connected => theme::ok(),
                        Status::Closed(_) => theme::text_dim(),
                        Status::Error(_) => theme::err(),
                    };
                    let selected = i == self.active_tab;
                    let title = t.title();
                    let short: String = title.chars().take(32).collect();
                    ui.horizontal(|ui| {
                        let (r, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(r.center(), 4.0, dot);
                        if ui.selectable_label(selected, short).clicked() {
                            self.active_tab = i;
                        }
                        if ui.small_button("x").on_hover_text(tr("Fermer (Ctrl+Maj+W)", "Close (Ctrl+Shift+W)")).clicked() {
                            close = Some(i);
                        }
                    });
                    ui.add_space(6.0);
                }
            });
        });
        if let Some(i) = close {
            self.tabs[i].close();
            self.tabs.remove(i);
            if self.active_tab >= self.tabs.len() && !self.tabs.is_empty() {
                self.active_tab = self.tabs.len() - 1;
            }
            return;
        }
        let i = self.active_tab;
        let reconnect = matches!(self.tabs[i].status(), Status::Closed(_) | Status::Error(_)) && self.tabs[i].as_files().is_none_or(|f| f.cert_prompt.is_none());
        if reconnect {
            let mut again = false;
            ui.horizontal(|ui| {
                if ui.button(tr("Reconnecter", "Reconnect")).clicked() {
                    again = true;
                }
            });
            if again
                && let Some(cid) = self.tabs[i].conn_id() {
                    self.tabs[i].close();
                    self.tabs.remove(i);
                    self.open_connection(cid, Answers::default());
                    return;
                }
        }
        let can_sftp = self.tabs[i].as_term().is_some_and(|t| t.status == Status::Connected && t.session().is_some());
        if can_sftp {
            let mut open = false;
            ui.horizontal(|ui| {
                ui.add_space(6.0);
                theme::section(ui, tr("Terminal SSH", "SSH terminal"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.add_space(6.0);
                    if ui.small_button(tr("Ouvrir les fichiers", "Open files")).on_hover_text(tr("Transférer des fichiers par SFTP, dans un nouvel onglet", "Transfer files over SFTP, in a new tab")).clicked() {
                        open = true;
                    }
                });
            });
            if open {
                self.open_sftp_from_tab(i);
                return;
            }
        }
        self.tabs[i].ui(ui);
    }

    fn welcome(&mut self, ui: &mut Ui) {
        ui.add_space(24.0);
        ui.horizontal(|ui| {
            ui.add_space(24.0);
            ui.vertical(|ui| {
                ui.heading(tr("Bienvenue dans kconnect", "Welcome to kconnect"));
                ui.add_space(8.0);
                egui::Frame::new().fill(theme::card()).inner_margin(16.0).corner_radius(4.0).show(ui, |ui| {
                    ui.set_width(560.0);
                    theme::section(ui, tr("Démarrer", "Getting started"));
                    ui.label(tr("• Double-cliquez une connexion de l'arbre pour l'ouvrir dans un onglet.", "• Double-click a connection in the tree to open it in a tab."));
                    ui.label(tr("• « Importer » reprend vos sessions PuTTY (.reg, ~/.putty/sessions) et sites FileZilla (sitemanager.xml).", "• \"Import\" brings in your PuTTY sessions (.reg, ~/.putty/sessions) and FileZilla sites (sitemanager.xml)."));
                    ui.label(tr("• « Clés SSH » génère, importe (OpenSSH, PPK v2/v3, PEM), exporte et déploie vos clés.", "• \"SSH keys\" generates, imports (OpenSSH, PPK v2/v3, PEM), exports and deploys your keys."));
                    ui.label(tr("• « Identifiants » regroupe utilisateur + mot de passe/clé, réutilisables par dossier.", "• \"Credentials\" stores user name + password/key, reusable per folder."));
                    ui.add_space(8.0);
                    theme::section(ui, tr("Raccourcis", "Shortcuts"));
                    ui.label(tr("Ctrl+Maj+N nouvelle connexion · Ctrl+Maj+W fermer l'onglet · Ctrl+PgSuiv onglet suivant", "Ctrl+Shift+N new connection · Ctrl+Shift+W close tab · Ctrl+PgDn next tab"));
                    ui.label(tr("Ctrl+Maj+C / Ctrl+Maj+V copier / coller · Maj+Inser coller · Maj+PgPréc/PgSuiv historique", "Ctrl+Shift+C / Ctrl+Shift+V copy / paste · Shift+Insert paste · Shift+PgUp/PgDn scrollback"));
                    ui.label(tr("Sélection à la souris = copie ; clic droit ou milieu = collage (comme PuTTY).", "Mouse selection = copy; right or middle click = paste (like PuTTY)."));
                });
                if let Some(Sel::Conn(id)) = self.sel
                    && let Some(c) = self.store.connection(id).cloned() {
                        ui.add_space(12.0);
                        egui::Frame::new().fill(theme::card()).inner_margin(16.0).corner_radius(4.0).show(ui, |ui| {
                            ui.set_width(560.0);
                            theme::section(ui, c.protocol.label());
                            ui.label(RichText::new(&c.name).size(18.0));
                            let eff = self.store.effective(&c);
                            ui.label(format!("{}@{}:{}", eff.username.clone().unwrap_or_else(|| "?".into()), c.host, c.port));
                            if let Some(src) = &eff.credential_source {
                                ui.label(RichText::new(tf!("Identifiant hérité de : {src}", "Credential inherited from: {src}")).color(theme::text_dim()));
                            }
                            ui.horizontal(|ui| {
                                if ui.add(egui::Button::new(tr("Ouvrir", "Open")).fill(theme::accent_dark())).clicked() {
                                    self.open_connection(id, Answers::default());
                                }
                                if ui.button(tr("Modifier…", "Edit…")).clicked() {
                                    self.apply_tree_action(TreeAction::Edit(id));
                                }
                            });
                        });
                    }
            });
        });
    }

    // --------------------------------------------------------- éditeurs ---

    fn cred_combo(ui: &mut Ui, id: &str, store: &Store, value: &mut CredRef, allow_inherit: bool) {
        let label = match value {
            CredRef::Inherit => tr("Hériter du dossier", "Inherit from folder").to_string(),
            CredRef::Ask => tr("Demander à la connexion", "Ask when connecting").to_string(),
            CredRef::Credential(c) => store.credential(*c).map(|c| format!("{} ({})", c.name, c.username)).unwrap_or_else(|| "?".into()),
        };
        egui::ComboBox::from_id_salt(id).selected_text(label).width(260.0).show_ui(ui, |ui| {
            if allow_inherit {
                ui.selectable_value(value, CredRef::Inherit, tr("Hériter du dossier", "Inherit from folder"));
            }
            ui.selectable_value(value, CredRef::Ask, tr("Demander à la connexion", "Ask when connecting"));
            for c in &store.credentials {
                ui.selectable_value(value, CredRef::Credential(c.id), format!("{} ({})", c.name, c.username));
            }
        });
    }

    pub(crate) fn key_combo(ui: &mut Ui, id: &str, store: &Store, value: &mut Option<Uuid>) {
        let label = value.and_then(|k| store.key(k)).map(|k| k.name.clone()).unwrap_or_else(|| tr("(aucune / héritée)", "(none / inherited)").into());
        egui::ComboBox::from_id_salt(id).selected_text(label).width(260.0).show_ui(ui, |ui| {
            ui.selectable_value(value, None, tr("(aucune / héritée)", "(none / inherited)"));
            for k in &store.keys {
                ui.selectable_value(value, Some(k.id), format!("{} {}", k.name, k.fingerprint));
            }
        });
    }

    fn folder_combo(ui: &mut Ui, id: &str, store: &Store, value: &mut Option<Uuid>, exclude: Option<Uuid>) {
        let label = if value.is_none() { tr("(racine)", "(root)").to_string() } else { store.folder_path(*value) };
        egui::ComboBox::from_id_salt(id).selected_text(label).width(260.0).show_ui(ui, |ui| {
            ui.selectable_value(value, None, tr("(racine)", "(root)"));
            let mut fs: Vec<_> = store.folders.iter().filter(|f| Some(f.id) != exclude).map(|f| (store.folder_path(Some(f.id)), f.id)).collect();
            fs.sort();
            for (p, fid) in fs {
                ui.selectable_value(value, Some(fid), p);
            }
        });
    }

    fn conn_editor_window(&mut self, ctx: &egui::Context) {
        let Some(ed) = &mut self.conn_editor else { return };
        let mut open = true;
        let mut save = false;
        let mut cancel = false;
        let title = if ed.is_new { tr("Nouvelle connexion", "New connection") } else { tr("Modifier la connexion", "Edit connection") };
        egui::Window::new(title).open(&mut open).resizable(true).default_width(560.0).collapsible(false).show(ctx, |ui| {
            let c = &mut ed.conn;
            egui::Grid::new("conn-grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label(tr("Nom", "Name"));
                ui.text_edit_singleline(&mut c.name);
                ui.end_row();
                ui.label(tr("Protocole", "Protocol"));
                let before = c.protocol;
                egui::ComboBox::from_id_salt("proto").selected_text(c.protocol.label()).show_ui(ui, |ui| {
                    for p in Protocol::ALL {
                        ui.selectable_value(&mut c.protocol, p, p.label());
                    }
                });
                if before != c.protocol && c.port == before.default_port() {
                    c.port = c.protocol.default_port();
                }
                ui.end_row();
                ui.label(tr("Hôte", "Host"));
                ui.text_edit_singleline(&mut c.host);
                ui.end_row();
                ui.label("Port");
                ui.add(egui::DragValue::new(&mut c.port).range(1..=65535));
                ui.end_row();
                ui.label(tr("Dossier", "Folder"));
                Self::folder_combo(ui, "conn-folder", &self.store, &mut c.folder, None);
                ui.end_row();
                ui.label(tr("Identifiant", "Credential"));
                Self::cred_combo(ui, "conn-cred", &self.store, &mut c.credential, true);
                ui.end_row();
                ui.label(tr("Utilisateur (priorité)", "User name (overrides)"));
                let mut u = c.username.clone().unwrap_or_default();
                if ui.text_edit_singleline(&mut u).changed() {
                    c.username = (!u.is_empty()).then_some(u);
                }
                ui.end_row();
                // RDP n'utilise pas de clé SSH : pas de champ (une clé déjà enregistrée dans connections.json est gardée telle quelle)
                if c.protocol != Protocol::Rdp {
                    ui.label(tr("Clé SSH (priorité)", "SSH key (overrides)"));
                    Self::key_combo(ui, "conn-key", &self.store, &mut c.key);
                    ui.end_row();
                }
            });
            let eff = self.store.effective(c);
            let eff_user = eff.username.clone().unwrap_or_else(|| "—".into());
            let eff_cred = eff.credential.and_then(|x| self.store.credential(x)).map(|x| x.name.clone()).unwrap_or_else(|| "—".into());
            let eff_text = if c.protocol == Protocol::Rdp {
                tf!("Effectif : utilisateur {} · identifiant {}", "Effective: user {} · credential {}", eff_user, eff_cred)
            } else {
                let eff_key = eff.key.and_then(|k| self.store.key(k)).map(|k| k.name.clone()).unwrap_or_else(|| "—".into());
                tf!("Effectif : utilisateur {} · identifiant {} · clé {}", "Effective: user {} · credential {} · key {}", eff_user, eff_cred, eff_key)
            };
            ui.label(RichText::new(eff_text).size(12.0).color(theme::text_dim()));
            if matches!(c.protocol, Protocol::Ssh | Protocol::Sftp | Protocol::Telnet) {
                ui.separator();
                theme::section(ui, "SSH / terminal");
                egui::Grid::new("ssh-grid").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    ui.label(tr("Type de terminal", "Terminal type"));
                    ui.text_edit_singleline(&mut c.ssh.term_type);
                    ui.end_row();
                    ui.label(tr("Keepalive (s, 0 = non)", "Keepalive (s, 0 = off)"));
                    ui.add(egui::DragValue::new(&mut c.ssh.keepalive_secs).range(0..=3600));
                    ui.end_row();
                    ui.label(tr("Transfert d'agent", "Agent forwarding"));
                    ui.checkbox(&mut c.ssh.agent_forwarding, "");
                    ui.end_row();
                });
                ui.label(tr("Redirections (une par ligne : L[adresse:]port=hôte:port, R port=hôte:port, D port)", "Port forwarding (one per line: L[address:]port=host:port, R port=host:port, D port)"));
                ui.add(egui::TextEdit::multiline(&mut ed.fw_text).desired_rows(3).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY));
            }
            if c.protocol.is_file_transfer() && c.protocol != Protocol::Sftp {
                ui.separator();
                theme::section(ui, "FTP");
                ui.checkbox(&mut c.ftp.passive, tr("Mode passif", "Passive mode"));
            }
            if c.protocol.is_file_transfer() {
                egui::Grid::new("ftp-grid").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    ui.label(tr("Dossier distant initial", "Initial remote folder"));
                    ui.text_edit_singleline(&mut c.ftp.remote_dir);
                    ui.end_row();
                    ui.label(tr("Dossier local initial", "Initial local folder"));
                    ui.text_edit_singleline(&mut c.ftp.local_dir);
                    ui.end_row();
                });
            }
            if c.protocol == Protocol::Rdp {
                ui.separator();
                theme::section(ui, "RDP");
                egui::Grid::new("rdp-grid").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
                    ui.label(tr("Domaine", "Domain"));
                    ui.text_edit_singleline(&mut c.rdp.domain);
                    ui.end_row();
                    ui.label(tr("Taille initiale", "Initial size"));
                    ui.horizontal(|ui| {
                        ui.add(egui::DragValue::new(&mut c.rdp.width).range(200..=8192));
                        ui.label("x");
                        ui.add(egui::DragValue::new(&mut c.rdp.height).range(200..=8192));
                    });
                    ui.end_row();
                    ui.label(tr("Authentification NLA (CredSSP)", "NLA authentication (CredSSP)"));
                    ui.checkbox(&mut c.rdp.nla, "");
                    ui.end_row();
                    ui.label(tr("Presse-papiers partagé", "Shared clipboard"));
                    ui.checkbox(&mut c.rdp.clipboard, "");
                    ui.end_row();
                    ui.label(tr("Pipeline graphique H.264 (EGFX)", "H.264 graphics pipeline (EGFX)"));
                    ui.checkbox(&mut c.rdp.gfx, "");
                    ui.end_row();
                    ui.label(tr("Ajuster à la fenêtre", "Fit to window"));
                    ui.checkbox(&mut c.rdp.dynamic_resize, "");
                    ui.end_row();
                    ui.label(tr("Plein écran à l'ouverture", "Full screen on open"));
                    ui.checkbox(&mut c.rdp.fullscreen, "");
                    ui.end_row();
                });
                let mut use_gw = c.rdp.gateway.is_some();
                ui.checkbox(&mut use_gw, tr("Passer par une passerelle RD (HTTPS)", "Use an RD Gateway (HTTPS)"));
                if use_gw && c.rdp.gateway.is_none() {
                    c.rdp.gateway = Some(kconnect_core::model::RdpGateway { host: String::new(), port: 443, credential: CredRef::Inherit });
                }
                if !use_gw {
                    c.rdp.gateway = None;
                }
                if let Some(g) = &mut c.rdp.gateway {
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut g.host).hint_text(tr("passerelle", "gateway")).desired_width(200.0));
                        ui.add(egui::DragValue::new(&mut g.port).range(1..=65535));
                        Self::cred_combo(ui, "gw-cred", &self.store, &mut g.credential, true);
                    });
                    ui.label(RichText::new(tr("Identifiant « hérité » : celui du serveur.", "\"Inherited\" credential: the server's own.")).size(12.0).color(theme::text_dim()));
                }
            }
            ui.separator();
            theme::section(ui, tr("Mandataire", "Proxy"));
            ui.checkbox(&mut c.via_pangolin, tr("Passer par le client Pangolin (ressource privée ; SSH, SFTP, Telnet, RDP)", "Connect through the Pangolin client (private resource; SSH, SFTP, Telnet, RDP)"));
            let mut use_proxy = c.proxy.is_some();
            ui.checkbox(&mut use_proxy, tr("Passer par un mandataire (SOCKS4/5, HTTP CONNECT)", "Use a proxy (SOCKS4/5, HTTP CONNECT)"));
            if use_proxy && c.proxy.is_none() {
                c.proxy = Some(Proxy { kind: ProxyKind::Socks5, host: String::new(), port: 1080, username: String::new() });
            }
            if !use_proxy {
                c.proxy = None;
            }
            if let Some(p) = &mut c.proxy {
                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("proxy-kind").selected_text(format!("{:?}", p.kind)).show_ui(ui, |ui| {
                        ui.selectable_value(&mut p.kind, ProxyKind::Socks5, "Socks5");
                        ui.selectable_value(&mut p.kind, ProxyKind::Socks4, "Socks4");
                        ui.selectable_value(&mut p.kind, ProxyKind::Http, "Http");
                    });
                    ui.add(egui::TextEdit::singleline(&mut p.host).hint_text(tr("hôte", "host")).desired_width(180.0));
                    ui.add(egui::DragValue::new(&mut p.port).range(1..=65535));
                });
            }
            ui.separator();
            ui.label(tr("Notes", "Notes"));
            ui.add(egui::TextEdit::multiline(&mut c.notes).desired_rows(2).desired_width(f32::INFINITY));
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(tr("Enregistrer", "Save")).fill(theme::accent_dark())).clicked() {
                    save = true;
                }
                if ui.button(tr("Annuler", "Cancel")).clicked() {
                    cancel = true;
                }
            });
        });
        if save {
            let mut ed = self.conn_editor.take().unwrap();
            ed.conn.ssh.forwards = text_to_forwards(&ed.fw_text);
            ed.conn.host = ed.conn.host.trim().to_string();
            if ed.conn.host.is_empty() {
                self.toast(tr("L'hôte est obligatoire", "Host is required"), true);
                self.conn_editor = Some(ed);
                return;
            }
            if let Some(existing) = self.store.connection_mut(ed.conn.id) {
                *existing = ed.conn;
            } else {
                self.sel = Some(Sel::Conn(ed.conn.id));
                // dossier de la nouvelle connexion déplié : elle est visible tout de suite dans l'arbre
                if let Some(f) = ed.conn.folder {
                    self.set_expanded(f, true);
                }
                self.store.connections.push(ed.conn);
            }
            self.save_store();
        } else if cancel || !open {
            self.conn_editor = None;
        }
    }

    fn folder_editor_window(&mut self, ctx: &egui::Context) {
        let Some(ed) = &mut self.folder_editor else { return };
        let mut open = true;
        let mut save = false;
        let title = if ed.is_new { tr("Nouveau dossier", "New folder") } else { tr("Propriétés du dossier", "Folder properties") };
        egui::Window::new(title).open(&mut open).collapsible(false).default_width(460.0).show(ctx, |ui| {
            egui::Grid::new("folder-grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                ui.label(tr("Nom", "Name"));
                ui.text_edit_singleline(&mut ed.folder.name);
                ui.end_row();
                ui.label(tr("Parent", "Parent"));
                Self::folder_combo(ui, "folder-parent", &self.store, &mut ed.folder.parent, Some(ed.folder.id));
                ui.end_row();
                ui.label(tr("Identifiant hérité", "Inherited credential"));
                Self::cred_combo(ui, "folder-cred", &self.store, &mut ed.folder.credential, true);
                ui.end_row();
                ui.label(tr("Clé SSH héritée", "Inherited SSH key"));
                Self::key_combo(ui, "folder-key", &self.store, &mut ed.folder.key);
                ui.end_row();
            });
            ui.label(RichText::new(tr("Les connexions et sous-dossiers qui « héritent » utilisent cet identifiant et cette clé.", "Connections and subfolders set to \"inherit\" use this credential and key.")).size(12.0).color(theme::text_dim()));
            if ui.add(egui::Button::new(tr("Enregistrer", "Save")).fill(theme::accent_dark())).clicked() {
                save = true;
            }
        });
        if save {
            let ed = self.folder_editor.take().unwrap();
            if !self.store.can_move_folder(ed.folder.id, ed.folder.parent) {
                self.toast(tr("Déplacement impossible : boucle de dossiers", "Cannot move: folder loop"), true);
                return;
            }
            if let Some(f) = self.store.folders.iter_mut().find(|f| f.id == ed.folder.id) {
                *f = ed.folder;
            } else {
                if let Some(p) = ed.folder.parent {
                    self.set_expanded(p, true);
                }
                self.sel = Some(Sel::Folder(ed.folder.id));
                self.store.folders.push(ed.folder);
            }
            self.save_store();
        } else if !open {
            self.folder_editor = None;
        }
    }

    fn prompt_modal(&mut self, ctx: &egui::Context) {
        let Some(p) = &mut self.prompt else { return };
        let mut submit = false;
        let mut cancel = false;
        let conn_name = self.store.connection(p.conn).map(|c| c.name.clone()).unwrap_or_default();
        egui::Modal::new(egui::Id::unique("prompt")).show(ctx, |ui| {
            ui.set_width(380.0);
            let (title, hint, secret) = match &p.need {
                Need::Username => (tr("Nom d'utilisateur", "User name"), tr("utilisateur", "user name"), false),
                Need::Password => (tr("Mot de passe", "Password"), tr("mot de passe", "password"), true),
                Need::KeyPassphrase(_) => (tr("Phrase de passe de la clé", "Key passphrase"), tr("phrase de passe", "passphrase"), true),
            };
            ui.heading(title);
            ui.label(RichText::new(&conn_name).color(theme::text_dim()));
            if let Need::KeyPassphrase(path) = &p.need {
                ui.label(RichText::new(path).size(12.0).color(theme::text_dim()));
            }
            let r = ui.add(egui::TextEdit::singleline(&mut p.input).password(secret).hint_text(hint).desired_width(f32::INFINITY));
            r.request_focus();
            if p.need == Need::Password {
                ui.checkbox(&mut p.remember, tr("Mémoriser dans un nouvel identifiant (coffre/trousseau)", "Remember in a new credential (vault/keyring)"));
            }
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit = true;
            }
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(tr("Valider", "OK")).fill(theme::accent_dark())).clicked() {
                    submit = true;
                }
                if ui.button(tr("Annuler", "Cancel")).clicked() {
                    cancel = true;
                }
            });
        });
        if cancel {
            self.prompt = None;
        } else if submit {
            let p = self.prompt.take().unwrap();
            let mut answers = p.answers.clone();
            let value = p.input.clone();
            match p.need {
                Need::Username => answers.username = Some(value),
                Need::Password => {
                    if p.remember {
                        self.remember_password(p.conn, answers.username.clone(), &value);
                    }
                    answers.password = Some(zeroize::Zeroizing::new(value));
                }
                Need::KeyPassphrase(_) => answers.passphrase = Some(zeroize::Zeroizing::new(value)),
            }
            self.open_connection(p.conn, answers);
        }
    }

    fn remember_password(&mut self, conn: Uuid, username: Option<String>, pw: &str) {
        let Some(c) = self.store.connection(conn).cloned() else { return };
        let eff = self.store.effective(&c);
        let user = username.or(eff.username).unwrap_or_default();
        let mut cred = Credential::new(&c.name, &user);
        cred.has_password = true;
        if let Err(e) = self.secrets.set(&cred.password_secret_id(), pw) {
            self.toast(tf!("Secret non enregistré : {e}", "Secret not saved: {e}"), true);
            return;
        }
        if let Some(cc) = self.store.connection_mut(conn) {
            cc.credential = CredRef::Credential(cred.id);
        }
        self.store.credentials.push(cred);
        self.save_store();
    }

    fn hostkey_modal(&mut self, ctx: &egui::Context) {
        let Some(p) = self.hostkeys.front() else { return };
        let mut decision = None;
        egui::Modal::new(egui::Id::unique("hostkey")).show(ctx, |ui| {
            ui.set_width(520.0);
            ui.heading(tr("Clé d'hôte inconnue", "Unknown host key"));
            ui.label(tf!("Le serveur {}:{} présente une clé qui n'est pas encore connue.", "The server {}:{} presents a key that is not known yet.", p.host, p.port));
            ui.add_space(6.0);
            egui::Grid::new("hk").num_columns(2).show(ui, |ui| {
                ui.label(tr("Algorithme", "Algorithm"));
                ui.monospace(&p.algorithm);
                ui.end_row();
                ui.label(tr("Empreinte", "Fingerprint"));
                ui.monospace(&p.fingerprint);
                ui.end_row();
            });
            ui.label(RichText::new(tr("Vérifiez l'empreinte auprès de l'administrateur du serveur avant d'accepter.", "Check the fingerprint with the server administrator before accepting.")).color(theme::warn()));
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(tr("Accepter et enregistrer", "Accept and save")).fill(theme::accent_dark())).clicked() {
                    decision = Some(HostKeyDecision::AcceptAndSave);
                }
                if ui.button(tr("Accepter une fois", "Accept once")).clicked() {
                    decision = Some(HostKeyDecision::AcceptOnce);
                }
                if ui.button(tr("Refuser", "Reject")).clicked() {
                    decision = Some(HostKeyDecision::Reject);
                }
            });
        });
        if let Some(d) = decision {
            let p = self.hostkeys.pop_front().unwrap();
            let _ = p.reply.send(d);
        }
    }

    fn toasts_ui(&mut self, ctx: &egui::Context) {
        self.toasts.retain(|t| t.1.elapsed() < Duration::from_secs(6));
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::unique("toasts")).anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-16.0, -34.0)).show(ctx, |ui| {
            for (msg, _, err) in &self.toasts {
                egui::Frame::new().fill(if *err { theme::err().gamma_multiply(0.35) } else { theme::card_hi() }).inner_margin(10.0).corner_radius(4.0).show(ui, |ui| {
                    ui.label(msg);
                });
            }
        });
        ctx.request_repaint_after(Duration::from_millis(500));
    }

    // ------------------------------------------------------------- clés ---

    fn keys_view(&mut self, ui: &mut Ui) {
        ui.heading(tr("Clés SSH", "SSH keys"));
        ui.add_space(6.0);
        ui.columns(2, |cols| {
            let ui = &mut cols[0];
            egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
                theme::section(ui, tr("Clés", "Keys"));
                if self.store.keys.is_empty() {
                    ui.label(RichText::new(tr("Aucune clé. Générez-en une ou importez un fichier.", "No keys. Generate one or import a file.")).color(theme::text_dim()));
                }
                egui::ScrollArea::vertical().max_height(420.0).show(ui, |ui| {
                    for k in &self.store.keys {
                        let sel = self.keyf.selected == Some(k.id);
                        let where_ = if k.external_path.is_some() { tr("fichier", "file") } else { tr("coffre", "vault") };
                        let r = ui.selectable_label(sel, format!("{}  ·  {}  ·  {}\n{}", k.name, k.algorithm, where_, k.fingerprint));
                        if r.clicked() {
                            self.keyf.selected = Some(k.id);
                        }
                    }
                });
            });
            let ui = &mut cols[1];
            egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
                theme::section(ui, tr("Générer", "Generate"));

                ui.horizontal(|ui| {
                    egui::ComboBox::from_id_salt("kind").selected_text(KeyKind::ALL[self.keyf.kind_idx].label()).show_ui(ui, |ui| {
                        for (i, k) in KeyKind::ALL.iter().enumerate() {
                            ui.selectable_value(&mut self.keyf.kind_idx, i, k.label());
                        }
                    });
                    ui.add(egui::TextEdit::singleline(&mut self.keyf.name).hint_text(tr("nom", "name")).desired_width(140.0));
                    ui.add(egui::TextEdit::singleline(&mut self.keyf.comment).hint_text(tr("commentaire", "comment")).desired_width(160.0));
                });
                if ui.add(egui::Button::new(tr("Générer dans le coffre", "Generate in vault")).fill(theme::accent_dark())).clicked() {
                    self.generate_key();
                }
                ui.separator();
                theme::section(ui, tr("Importer (OpenSSH, PPK v2/v3, PEM)", "Import (OpenSSH, PPK v2/v3, PEM)"));
                ui.add(egui::TextEdit::singleline(&mut self.keyf.import_path).hint_text(tr("chemin du fichier de clé privée", "private key file path")).desired_width(f32::INFINITY));
                ui.add(egui::TextEdit::singleline(&mut self.keyf.import_pass).password(true).hint_text(tr("phrase de passe (si chiffrée)", "passphrase (if encrypted)")).desired_width(f32::INFINITY));
                ui.horizontal(|ui| {
                    if ui.button(tr("Importer dans le coffre", "Import into vault")).clicked() {
                        self.import_key(false);
                    }
                    if ui.button(tr("Référencer le fichier", "Reference the file")).on_hover_text(tr("La clé reste dans son fichier ; la phrase de passe sera demandée à l'usage", "The key stays in its file; the passphrase is asked for when used")).clicked() {
                        self.import_key(true);
                    }
                });
            });
        });
        ui.add_space(8.0);
        if let Some(kid) = self.keyf.selected
            && let Some(k) = self.store.key(kid).cloned() {
                self.key_details(ui, &k);
            }
    }

    fn key_details(&mut self, ui: &mut Ui, k: &KeyEntry) {
        egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
            theme::section(ui, &tf!("Clé « {} »", "Key \"{}\"", k.name));
            ui.monospace(&k.fingerprint);
            ui.add(egui::TextEdit::multiline(&mut k.public_line.clone()).desired_rows(2).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY));
            if let Some(p) = &k.external_path {
                ui.label(RichText::new(tf!("Fichier : {p}", "File: {p}")).color(theme::text_dim()));
            }
            ui.horizontal(|ui| {
                if ui.button(tr("Copier la clé publique", "Copy public key")).clicked() {
                    ui.ctx().copy_text(k.public_line.clone());
                    self.toasts.push((tr("Clé publique copiée", "Public key copied").into(), Instant::now(), false));
                }
                if ui.button(tr("Charger dans l'agent", "Load into agent")).clicked() {
                    self.load_key_in_agent(k.id);
                }
                if ui.button(tr("Supprimer", "Delete")).clicked() {
                    let id = k.id;
                    let _ = self.secrets.delete(&key_secret_id(id));
                    self.store.keys.retain(|x| x.id != id);
                    for c in &mut self.store.connections {
                        if c.key == Some(id) {
                            c.key = None;
                        }
                    }
                    for f in &mut self.store.folders {
                        if f.key == Some(id) {
                            f.key = None;
                        }
                    }
                    self.keyf.selected = None;
                    self.save_store();
                }
            });
            ui.separator();
            theme::section(ui, tr("Exporter", "Export"));
            let fmts = ["OpenSSH", "PPK v3", "PPK v2", "PEM (PKCS#8)"];
            // retour à la ligne si la largeur manque ; champs à la largeur de leur indication (rien de tronqué, FR comme EN)
            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt("exfmt").selected_text(fmts[self.keyf.export_fmt]).show_ui(ui, |ui| {
                    for (i, f) in fmts.iter().enumerate() {
                        ui.selectable_value(&mut self.keyf.export_fmt, i, *f);
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut self.keyf.export_path).hint_text(tr("fichier de destination", "destination file")).desired_width(260.0));
                let hint = tr("phrase de passe (vide = aucune)", "passphrase (empty = none)");
                ui.add(egui::TextEdit::singleline(&mut self.keyf.export_pass).password(true).hint_text(hint).desired_width(hint_width(ui, hint, 200.0)));
                if ui.button(tr("Exporter", "Export")).clicked() {
                    self.export_key(k.id);
                }
            });
            if k.external_path.is_some() {
                ui.separator();
                theme::section(ui, tr("Changer la phrase de passe du fichier", "Change the file passphrase"));
                ui.horizontal_wrapped(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.keyf.old_pass).password(true).hint_text(tr("actuelle", "current")).desired_width(160.0));
                    let hint = tr("nouvelle (vide = aucune)", "new (empty = none)");
                    ui.add(egui::TextEdit::singleline(&mut self.keyf.new_pass).password(true).hint_text(hint).desired_width(hint_width(ui, hint, 180.0)));
                    if ui.button(tr("Appliquer", "Apply")).clicked() {
                        self.change_file_passphrase(k);
                    }
                });
            }
            ui.separator();
            theme::section(ui, tr("Déployer sur un hôte (ssh-copy-id)", "Deploy to a host (ssh-copy-id)"));
            ui.horizontal(|ui| {
                let label = self.keyf.deploy_conn.and_then(|c| self.store.connection(c)).map(|c| c.name.clone()).unwrap_or_else(|| tr("choisir une connexion SSH", "choose an SSH connection").into());
                egui::ComboBox::from_id_salt("deploy").selected_text(label).width(260.0).show_ui(ui, |ui| {
                    for c in self.store.connections.iter().filter(|c| c.protocol == Protocol::Ssh) {
                        ui.selectable_value(&mut self.keyf.deploy_conn, Some(c.id), &c.name);
                    }
                });
                if ui.button(tr("Déployer", "Deploy")).clicked()
                    && let Some(cid) = self.keyf.deploy_conn {
                        self.deploy_key(k.public_line.clone(), cid);
                    }
            });
            ui.label(RichText::new(tr("La connexion choisie s'ouvre avec son identifiant actuel, puis la clé est ajoutée à ~/.ssh/authorized_keys si absente.", "The chosen connection opens with its current credential, then the key is added to ~/.ssh/authorized_keys if missing.")).size(12.0).color(theme::text_dim()));
            ui.separator();
            theme::section(ui, tr("Associer", "Assign"));
            ui.label(RichText::new(tr("Associez la clé à une connexion (Modifier…), à un dossier (Propriétés) ou à un identifiant.", "Assign the key to a connection (Edit…), a folder (Properties) or a credential.")).size(12.0).color(theme::text_dim()));
        });
    }

    fn generate_key(&mut self) {
        let kind = KeyKind::ALL[self.keyf.kind_idx];
        let name = if self.keyf.name.trim().is_empty() { format!("{}-{}", kind.label().to_lowercase().replace(' ', "-"), self.store.keys.len() + 1) } else { self.keyf.name.trim().to_string() };
        let comment = if self.keyf.comment.is_empty() { name.clone() } else { self.keyf.comment.clone() };
        match keys::generate(kind, &comment) {
            Ok(k) => self.store_key_in_vault(name, k),
            Err(e) => self.toast(tf!("Génération impossible : {e}", "Cannot generate: {e}"), true),
        }
    }

    fn store_key_in_vault(&mut self, name: String, k: kconnect_net::russh::keys::PrivateKey) {
        let id = Uuid::new_v4();
        let text = match keys::export(&k, ExportFormat::OpenSsh, None) {
            Ok(t) => t,
            Err(e) => return self.toast(format!("{e}"), true),
        };
        if let Err(e) = self.secrets.set(&key_secret_id(id), &text) {
            return self.toast(tf!("Coffre : {e}", "Vault: {e}"), true);
        }
        let entry = KeyEntry {
            id,
            name,
            algorithm: k.algorithm().as_str().to_string(),
            fingerprint: keys::fingerprint(k.public_key()),
            public_line: keys::public_line(&k).unwrap_or_default(),
            comment: k.comment().to_string(),
            external_path: None,
        };
        self.keyf.selected = Some(id);
        self.store.keys.push(entry);
        self.save_store();
        self.toast(tr("Clé enregistrée dans le coffre", "Key saved in the vault"), false);
    }

    fn import_key(&mut self, reference_only: bool) {
        let path = self.keyf.import_path.trim().to_string();
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) => return self.toast(tf!("{path} : {e}", "{path}: {e}"), true),
        };
        let pass = (!self.keyf.import_pass.is_empty()).then(|| self.keyf.import_pass.clone());
        match keys::import(&text, pass.as_deref()) {
            Ok(k) => {
                let name = std::path::Path::new(&path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| tr("clé", "key").into());
                if reference_only {
                    let id = Uuid::new_v4();
                    self.store.keys.push(KeyEntry {
                        id,
                        name,
                        algorithm: k.algorithm().as_str().to_string(),
                        fingerprint: keys::fingerprint(k.public_key()),
                        public_line: keys::public_line(&k).unwrap_or_default(),
                        comment: k.comment().to_string(),
                        external_path: Some(path),
                    });
                    self.keyf.selected = Some(id);
                    self.save_store();
                } else {
                    self.store_key_in_vault(name, k);
                }
                self.keyf.import_pass.clear();
            }
            Err(e) => self.toast(tf!("Import impossible : {e}", "Cannot import: {e}"), true),
        }
    }

    fn export_key(&mut self, id: Uuid) {
        let k = match session::load_key(&self.store, &mut self.secrets, id, None) {
            Ok(k) => k,
            Err(_) => return self.toast(tr("Clé illisible (fichier chiffré : utilisez « Changer la phrase de passe » ou importez-la)", "Unreadable key (encrypted file: use \"Change the file passphrase\" or import it)"), true),
        };
        let fmt = [ExportFormat::OpenSsh, ExportFormat::PpkV3, ExportFormat::PpkV2, ExportFormat::Pem][self.keyf.export_fmt];
        let pass = (!self.keyf.export_pass.is_empty()).then(|| self.keyf.export_pass.clone());
        match keys::export(&k, fmt, pass.as_deref()) {
            Ok(text) => {
                let path = self.keyf.export_path.trim().to_string();
                match kconnect_core::vault::atomic_write(std::path::Path::new(&path), text.as_bytes()) {
                    Ok(()) => self.toast(tf!("Exportée vers {path}", "Exported to {path}"), false),
                    Err(e) => self.toast(tf!("{path} : {e}", "{path}: {e}"), true),
                }
            }
            Err(e) => self.toast(tf!("Export impossible : {e}", "Cannot export: {e}"), true),
        }
        self.keyf.export_pass.clear();
    }

    fn change_file_passphrase(&mut self, k: &KeyEntry) {
        let Some(path) = &k.external_path else { return };
        let res = std::fs::read_to_string(path).map_err(|e| e.to_string()).and_then(|t| {
            let old = (!self.keyf.old_pass.is_empty()).then(|| self.keyf.old_pass.clone());
            let new = (!self.keyf.new_pass.is_empty()).then(|| self.keyf.new_pass.clone());
            keys::change_passphrase(&t, old.as_deref(), new.as_deref()).map_err(|e| e.to_string())
        });
        match res.and_then(|t| kconnect_core::vault::atomic_write(std::path::Path::new(path), t.as_bytes()).map_err(|e| e.to_string())) {
            Ok(()) => self.toast(tr("Phrase de passe modifiée", "Passphrase changed"), false),
            Err(e) => self.toast(e, true),
        }
        self.keyf.old_pass.clear();
        self.keyf.new_pass.clear();
    }

    fn load_key_in_agent(&mut self, id: Uuid) {
        match session::load_key(&self.store, &mut self.secrets, id, None) {
            Ok(k) => {
                let agent = self.agent.clone();
                let _ = self.rt.block_on(async move { agent.add(k).await });
                self.toast(tr("Clé chargée dans l'agent intégré", "Key loaded into the built-in agent"), false);
            }
            Err(_) => self.toast(tr("Clé chiffrée : importez-la dans le coffre d'abord", "Encrypted key: import it into the vault first"), true),
        }
    }

    fn deploy_key(&mut self, public_line: String, conn_id: Uuid) {
        let Some(conn) = self.store.connection(conn_id).cloned() else { return };
        match session::prepare(&self.store, &mut self.secrets, &conn, &Answers::default(), Some(&self.agent), self.dd.known_hosts(), self.hostkey_tx.clone()) {
            Ok(p) => {
                let (tx, rx) = tokio::sync::oneshot::channel();
                self.rt.spawn(async move {
                    let r = async {
                        let s = kconnect_net::ssh::SshSession::connect(&p.target).await.map_err(|e| e.to_string())?;
                        let added = s.copy_id(&public_line, None).await.map_err(|e| e.to_string())?;
                        s.disconnect().await;
                        Ok::<bool, String>(added)
                    }
                    .await;
                    let _ = tx.send(r);
                });
                self.pending_deploys.push((conn.name.clone(), rx));
            }
            Err(_) => self.toast(tr("Identifiant incomplet pour cette connexion : ouvrez-la une fois pour saisir le mot de passe", "Incomplete credential for this connection: open it once to enter the password"), true),
        }
    }

    // ------------------------------------------------------ identifiants ---

    fn creds_view(&mut self, ui: &mut Ui) {
        ui.heading(tr("Identifiants", "Credentials"));
        ui.label(RichText::new(tr("Un identifiant (utilisateur + mot de passe et/ou clé) se partage entre connexions ; affecté à un dossier, il est hérité par tout son contenu.", "A credential (user name + password and/or key) is shared between connections; assigned to a folder, it is inherited by everything in it.")).color(theme::text_dim()));
        ui.add_space(6.0);
        ui.columns(2, |cols| {
            let ui = &mut cols[0];
            egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
                theme::section(ui, tr("Identifiants", "Credentials"));
                if ui.button(tr("+ Nouvel identifiant", "+ New credential")).clicked() {
                    self.credf = CredForm::default();
                }
                for c in &self.store.credentials {
                    let users = self.store.connections.iter().filter(|x| x.credential == CredRef::Credential(c.id)).count()
                        + self.store.folders.iter().filter(|x| x.credential == CredRef::Credential(c.id)).count();
                    let sel = self.credf.selected == Some(c.id);
                    if ui.selectable_label(sel, tf!("{}  ·  {}  ·  utilisé {}×", "{}  ·  {}  ·  used {}×", c.name, c.username, users)).clicked() {
                        self.credf = CredForm { selected: Some(c.id), name: c.name.clone(), username: c.username.clone(), key: c.key, ..Default::default() };
                    }
                }
            });
            let ui = &mut cols[1];
            egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
                theme::section(ui, if self.credf.selected.is_some() { tr("Modifier", "Edit") } else { tr("Créer", "Create") });
                egui::Grid::new("cred-grid").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
                    ui.label(tr("Nom", "Name"));
                    ui.text_edit_singleline(&mut self.credf.name);
                    ui.end_row();
                    ui.label(tr("Utilisateur", "User name"));
                    ui.text_edit_singleline(&mut self.credf.username);
                    ui.end_row();
                    ui.label(tr("Mot de passe", "Password"));
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.credf.password).password(!self.credf.show).hint_text(tr("vide = inchangé", "empty = unchanged")).desired_width(200.0));
                        ui.checkbox(&mut self.credf.show, tr("afficher", "show"));
                    });
                    ui.end_row();
                    ui.label(tr("Clé SSH", "SSH key"));
                    Self::key_combo(ui, "cred-key", &self.store, &mut self.credf.key);
                    ui.end_row();
                });
                ui.separator();
                theme::section(ui, tr("Générateur de mot de passe", "Password generator"));
                let o = &mut self.credf.pgen.0;
                ui.horizontal(|ui| {
                    ui.add(egui::Slider::new(&mut o.length, 8..=64).text(tr("caractères", "characters")));
                });
                ui.horizontal(|ui| {
                    ui.checkbox(&mut o.lower, "a-z");
                    ui.checkbox(&mut o.upper, "A-Z");
                    ui.checkbox(&mut o.digits, "0-9");
                    ui.checkbox(&mut o.symbols, tr("symboles", "symbols"));
                    ui.checkbox(&mut o.no_ambiguous, tr("sans ambigus", "no ambiguous"));
                });
                ui.horizontal(|ui| {
                    if ui.button(tr("Générer", "Generate")).clicked() {
                        self.credf.password = passgen::generate(&self.credf.pgen.0);
                        self.credf.show = true;
                    }
                    ui.label(RichText::new(format!("~ {:.0} bits", passgen::entropy_bits(&self.credf.pgen.0))).color(theme::text_dim()));
                });
                ui.separator();
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new(tr("Enregistrer", "Save")).fill(theme::accent_dark())).clicked() {
                        self.save_credential();
                    }
                    if self.credf.selected.is_some() && ui.button(tr("Supprimer", "Delete")).clicked() {
                        self.delete_credential();
                    }
                });
            });
        });
    }

    fn save_credential(&mut self) {
        let f = &self.credf;
        if f.name.trim().is_empty() {
            return self.toast(tr("Nom obligatoire", "Name is required"), true);
        }
        let mut cred = match f.selected.and_then(|id| self.store.credential(id).cloned()) {
            Some(c) => c,
            None => Credential::new(f.name.trim(), f.username.trim()),
        };
        cred.name = f.name.trim().into();
        cred.username = f.username.trim().into();
        cred.key = f.key;
        if !f.password.is_empty() {
            if let Err(e) = self.secrets.set(&cred.password_secret_id(), &f.password) {
                return self.toast(tf!("Secret non enregistré : {e}", "Secret not saved: {e}"), true);
            }
            cred.has_password = true;
        }
        let id = cred.id;
        if let Some(c) = self.store.credentials.iter_mut().find(|c| c.id == id) {
            *c = cred;
        } else {
            self.store.credentials.push(cred);
        }
        self.credf.password.clear();
        self.credf.selected = Some(id);
        self.save_store();
        self.toast(tr("Identifiant enregistré", "Credential saved"), false);
    }

    fn delete_credential(&mut self) {
        let Some(id) = self.credf.selected else { return };
        if let Some(c) = self.store.credential(id).cloned() {
            let _ = self.secrets.delete(&c.password_secret_id());
        }
        self.store.credentials.retain(|c| c.id != id);
        for c in &mut self.store.connections {
            if c.credential == CredRef::Credential(id) {
                c.credential = CredRef::Inherit;
            }
        }
        for f in &mut self.store.folders {
            if f.credential == CredRef::Credential(id) {
                f.credential = CredRef::Inherit;
            }
        }
        self.credf = CredForm::default();
        self.save_store();
    }

    // ------------------------------------------------------------ import ---

    fn import_view(&mut self, ui: &mut Ui) {
        ui.heading(tr("Importer", "Import"));
        ui.add_space(6.0);
        egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
            let kinds = [
                tr("Sessions PuTTY — export .reg (Windows)", "PuTTY sessions — .reg export (Windows)"),
                tr("Sessions PuTTY — dossier ~/.putty/sessions (Linux)", "PuTTY sessions — ~/.putty/sessions folder (Linux)"),
                tr("Sites FileZilla — sitemanager.xml", "FileZilla sites — sitemanager.xml"),
            ];
            for (i, k) in kinds.iter().enumerate() {
                ui.radio_value(&mut self.importf.kind, i, *k);
            }
            ui.label(RichText::new(match self.importf.kind {
                0 => tr("Sous Windows : regedit -> HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions -> Exporter, ou `reg export HKCU\\Software\\SimonTatham\\PuTTY\\Sessions putty.reg`.", "On Windows: regedit -> HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions -> Export, or `reg export HKCU\\Software\\SimonTatham\\PuTTY\\Sessions putty.reg`."),
                1 => tr("Dossier par défaut : ~/.putty/sessions", "Default folder: ~/.putty/sessions"),
                _ => tr("Linux : ~/.config/filezilla/sitemanager.xml · Windows : %APPDATA%\\FileZilla\\sitemanager.xml", "Linux: ~/.config/filezilla/sitemanager.xml · Windows: %APPDATA%\\FileZilla\\sitemanager.xml"),
            }).size(12.0).color(theme::text_dim()));
            ui.add(egui::TextEdit::singleline(&mut self.importf.path).hint_text(tr("chemin", "path")).desired_width(f32::INFINITY));
            if ui.button(tr("Analyser", "Analyze")).clicked() {
                let path = std::path::PathBuf::from(self.importf.path.trim());
                let r = match self.importf.kind {
                    0 => std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| import::import_putty_reg(&b).map_err(|e| e.to_string())),
                    1 => import::import_putty_dir(&path).map_err(|e| e.to_string()),
                    _ => std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| import::import_filezilla(&b).map_err(|e| e.to_string())),
                };
                match r {
                    Ok(rep) => {
                        self.importf.report = Some(rep);
                        self.importf.error = None;
                    }
                    Err(e) => {
                        self.importf.report = None;
                        self.importf.error = Some(e);
                    }
                }
            }
            if let Some(e) = &self.importf.error {
                ui.colored_label(theme::err(), e);
            }
        });
        let mut do_import = false;
        if let Some(rep) = &self.importf.report {
            ui.add_space(8.0);
            egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
                theme::section(ui, &tf!("{} entrée(s) à importer, {} ignorée(s)", "Entries to import: {}, skipped: {}", rep.items.len(), rep.skipped.len()));
                egui::Grid::new("imp").striped(true).num_columns(5).show(ui, |ui| {
                    for h in [tr("Nom", "Name"), tr("Protocole", "Protocol"), tr("Hôte", "Host"), tr("Utilisateur", "User name"), tr("Dossier", "Folder")] {
                        ui.label(RichText::new(h).strong());
                    }
                    ui.end_row();
                    for it in &rep.items {
                        ui.label(&it.connection.name);
                        ui.label(it.connection.protocol.label());
                        ui.label(format!("{}:{}", it.connection.host, it.connection.port));
                        ui.label(it.username.clone().unwrap_or_default());
                        ui.label(it.folder_path.join("/"));
                        ui.end_row();
                    }
                });
                for (n, why) in &rep.skipped {
                    ui.label(RichText::new(tf!("Ignorée : {n} — {why}", "Skipped: {n} — {why}")).color(theme::warn()));
                }
                if ui.add(egui::Button::new(tr("Importer", "Import")).fill(theme::accent_dark())).clicked() {
                    do_import = true;
                }
            });
        }
        if do_import {
            let rep = self.importf.report.take().unwrap();
            let applied = import::apply(&mut self.store, &rep);
            let mut failed = 0;
            for (id, secret) in &applied.secrets {
                if self.secrets.set(id, secret).is_err() {
                    failed += 1;
                }
            }
            self.save_store();
            self.toast(
                tf!("{} connexion(s), {} identifiant(s), {} clé(s) importés{}", "{} connection(s), {} credential(s), {} key(s) imported{}", applied.connections, applied.credentials, applied.keys, if failed > 0 { tf!(" — {failed} secret(s) non enregistrés", " — {failed} secret(s) not saved") } else { String::new() }),
                failed > 0,
            );
            self.view = View::Sessions;
        }
    }

    // ---------------------------------------------------------- réglages ---

    /// Démarre le client Pangolin avec les réglages et le secret du coffre / trousseau.
    pub fn pangolin_connect(&mut self) {
        let url = self.settings.pangolin_url.trim().to_string();
        let id = self.settings.pangolin_olm_id.trim().to_string();
        if url.is_empty() || id.is_empty() {
            self.toast(tr("Client Pangolin : serveur et identifiant du client requis", "Pangolin client: server and client ID required").to_string(), true);
            return;
        }
        let secret = match self.secrets.get("pangolin:secret") {
            Ok(Some(s)) => s,
            Ok(None) => {
                self.toast(tr("Client Pangolin : enregistrez d'abord le secret du client", "Pangolin client: save the client secret first").to_string(), true);
                return;
            }
            Err(e) => {
                self.toast(tf!("Client Pangolin : {e}", "Pangolin client: {e}"), true);
                return;
            }
        };
        let handle = kconnect_pangolin::spawn(kconnect_pangolin::PangolinConfig {
            endpoint: url,
            olm_id: id,
            secret: zeroize::Zeroizing::new(secret),
            org_id: self.settings.pangolin_org.trim().to_string(),
            tun: Some(self.settings.pangolin_tun.trim().to_string()).filter(|t| !t.is_empty()),
        });
        self.pangolin = Some(PangolinState { handle, status: tr("connexion…", "connecting…").into(), connected: false, tunnel_ip: String::new(), sites: vec![], up: vec![], socks: None, pending_socks: None });
    }

    pub fn pangolin_disconnect(&mut self) {
        if let Some(p) = self.pangolin.take() {
            p.handle.close();
        }
    }

    fn poll_pangolin(&mut self) {
        let Some(p) = &mut self.pangolin else { return };
        let mut msgs = Vec::new();
        let mut ended = false;
        while let Ok(e) = p.handle.events.try_recv() {
            use kconnect_pangolin::PangolinEvent as E;
            match e {
                E::Status(s) => p.status = s,
                E::Connected { tunnel_ip, server_version } => {
                    p.connected = true;
                    p.status = tf!("connecté (Pangolin {server_version})", "connected (Pangolin {server_version})");
                    p.tunnel_ip = tunnel_ip;
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let ctl = p.handle.ctl();
                    self.rt.spawn(async move {
                        let _ = tx.send(ctl.socks("127.0.0.1:0".parse().unwrap()).await);
                    });
                    p.pending_socks = Some(rx);
                }
                E::Sites(s) => p.sites = s,
                E::SiteUp(id) => {
                    if !p.up.contains(&id) {
                        p.up.push(id);
                    }
                }
                E::Error(m) => {
                    msgs.push((tf!("Client Pangolin : {m}", "Pangolin client: {m}"), true));
                    ended = true;
                }
                E::Closed(m) => {
                    msgs.push((tf!("Client Pangolin : {m}", "Pangolin client: {m}"), false));
                    ended = true;
                }
            }
        }
        if let Some(rx) = &mut p.pending_socks {
            match rx.try_recv() {
                Ok(Ok(a)) => {
                    p.socks = Some(a);
                    p.pending_socks = None;
                }
                Ok(Err(e)) => {
                    msgs.push((tf!("Client Pangolin, SOCKS : {e}", "Pangolin client, SOCKS: {e}"), true));
                    p.pending_socks = None;
                }
                Err(_) => {}
            }
        }
        if ended {
            self.pangolin = None;
        }
        for (m, err) in msgs {
            self.toast(m, err);
        }
    }

    /// Mandataire à utiliser pour une connexion « via Pangolin ».
    fn pangolin_socks(&mut self, conn: &kconnect_core::model::Connection) -> Result<Option<std::net::SocketAddr>, String> {
        if !conn.via_pangolin {
            return Ok(None);
        }
        match self.pangolin.as_ref().and_then(|p| p.socks) {
            Some(a) => Ok(Some(a)),
            None => Err(tf!("{} : le client Pangolin n'est pas connecté (Paramètres > Client Pangolin)", "{}: the Pangolin client is not connected (Settings > Pangolin client)", conn.name)),
        }
    }

    fn settings_view(&mut self, ui: &mut Ui) {
        ui.heading(tr("Paramètres", "Settings"));
        ui.add_space(6.0);
        let mut changed = false;
        egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
            theme::section(ui, tr("Stockage des secrets", "Secret storage"));
            if self.dd.is_portable() {
                ui.label(tr("Mode portable : coffre chiffré dans le dossier de données (obligatoire).", "Portable mode: encrypted vault in the data folder (mandatory)."));
            } else {
                ui.horizontal(|ui| {
                    changed |= ui.radio_value(&mut self.settings.secret_backend, SecretBackendKind::Vault, tr("Coffre chiffré kconnect", "kconnect encrypted vault")).changed();
                    changed |= ui.radio_value(&mut self.settings.secret_backend, SecretBackendKind::Keyring, tr("Trousseau du système", "System keyring")).changed();
                });
                ui.label(RichText::new(tr("Le changement prend effet au prochain démarrage ; les secrets existants ne sont pas migrés automatiquement.", "The change takes effect on next start; existing secrets are not migrated automatically.")).size(12.0).color(theme::text_dim()));
            }
            ui.horizontal(|ui| {
                ui.label(tr("Verrouillage automatique (min, 0 = jamais)", "Auto-lock (min, 0 = never)"));
                changed |= ui.add(egui::DragValue::new(&mut self.settings.auto_lock_minutes).range(0..=1440)).changed();
            });
            ui.separator();
            theme::section(ui, tr("Client Pangolin", "Pangolin client"));
            ui.label(RichText::new(tr("Client machine Pangolin (Olm) en espace utilisateur, sans droits administrateur : les connexions cochées « via Pangolin » passent par un mandataire SOCKS5 local vers les ressources privées.", "Pangolin machine client (Olm) in user space, without administrator rights: connections marked \"via Pangolin\" go through a local SOCKS5 proxy to the private resources.")).size(12.0).color(theme::text_dim()));
            ui.horizontal(|ui| {
                ui.label(tr("Serveur", "Server"));
                changed |= ui.add(egui::TextEdit::singleline(&mut self.settings.pangolin_url).hint_text(tr("https://pangolin.exemple.org", "https://pangolin.example.org")).desired_width(240.0)).changed();
                ui.label(tr("Identifiant du client", "Client ID"));
                changed |= ui.add(egui::TextEdit::singleline(&mut self.settings.pangolin_olm_id).desired_width(150.0)).changed();
                ui.label(tr("Organisation", "Organization"));
                changed |= ui.add(egui::TextEdit::singleline(&mut self.settings.pangolin_org).hint_text(tr("facultatif", "optional")).desired_width(90.0)).changed();
            });
            if cfg!(any(target_os = "linux", windows)) {
                let need = if cfg!(windows) { tr("administrateur et wintun.dll requis", "administrator and wintun.dll required") } else { tr("CAP_NET_ADMIN requis", "CAP_NET_ADMIN required") };
                ui.horizontal(|ui| {
                    ui.label(tr("Interface TUN (facultatif)", "TUN interface (optional)"));
                    changed |= ui.add(egui::TextEdit::singleline(&mut self.settings.pangolin_tun).hint_text(tr("ex. kconnect0", "e.g. kconnect0")).desired_width(120.0)).changed();
                    ui.label(RichText::new(tf!("Vide : sans droits. Rempli : tout le poste joint les ressources ({need}).", "Empty: no rights needed. Set: the whole computer reaches the resources ({need}).")).size(12.0).color(theme::text_dim()));
                });
            }
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.setf.pangolin_secret).password(true).hint_text(tr("secret du client", "client secret")).desired_width(240.0));
                if ui.button(tr("Enregistrer le secret", "Save secret")).clicked() {
                    let v = std::mem::take(&mut self.setf.pangolin_secret);
                    let r = self.secrets.set("pangolin:secret", v.trim());
                    self.toasts.push((r.map(|_| tr("Secret Pangolin enregistré", "Pangolin secret saved").to_string()).unwrap_or_else(|e| e.to_string()), Instant::now(), false));
                }
                if self.pangolin.is_none() {
                    if ui.button(tr("Connecter", "Connect")).clicked() {
                        self.pangolin_connect();
                    }
                } else if ui.button(tr("Déconnecter", "Disconnect")).clicked() {
                    self.pangolin_disconnect();
                }
            });
            if let Some(p) = &self.pangolin {
                ui.label(tf!("État : {}", "Status: {}", p.status));
                if p.connected {
                    ui.label(tf!("Adresse dans le tunnel : {}  ;  mandataire SOCKS5 : {}", "Tunnel address: {}  ;  SOCKS5 proxy: {}", p.tunnel_ip, p.socks.map(|a| a.to_string()).unwrap_or_else(|| "…".into())));
                    for s in &p.sites {
                        let up = if p.up.contains(&s.id) { tr("relié", "linked") } else { tr("poignée de main…", "handshake…") };
                        let al: Vec<String> = s.aliases.iter().map(|(a, ip)| format!("{a} = {ip}")).collect();
                        ui.label(tf!("Site {} ({up}) : {}  {}", "Site {} ({up}): {}  {}", s.name, s.allowed.join(", "), al.join(", ")));
                    }
                }
            }
            ui.separator();
            theme::section(ui, tr("Langue", "Language"));
            ui.horizontal(|ui| {
                use kconnect_core::paths::LanguageChoice;
                let lib_auto = tr("Auto (langue du système)", "Auto (system language)");
                for (v, lib) in [(LanguageChoice::Auto, lib_auto), (LanguageChoice::Fr, "Français"), (LanguageChoice::En, "English")] {
                    if ui.selectable_value(&mut self.settings.language, v, lib).changed() {
                        kconnect_i18n::set(self.settings.language.resolve());
                        self.h264_backend = None;
                        changed = true;
                    }
                }
            });
            ui.separator();
            let (titre_theme, choix) = theme::libelles(kconnect_i18n::is_en());
            theme::section(ui, titre_theme);
            ui.horizontal(|ui| {
                use kconnect_core::paths::ThemeChoice;
                for (v, lib) in [(ThemeChoice::Auto, choix[0]), (ThemeChoice::Light, choix[1]), (ThemeChoice::Dark, choix[2])] {
                    changed |= ui.selectable_value(&mut self.settings.theme, v, lib).changed();
                }
            });
            ui.separator();
            theme::section(ui, "Terminal");
            ui.horizontal(|ui| {
                ui.label(tr("Taille de police", "Font size"));
                changed |= ui.add(egui::DragValue::new(&mut self.settings.terminal_font_size).range(8.0..=32.0)).changed();
                ui.label(tr("Historique (lignes)", "Scrollback (lines)"));
                changed |= ui.add(egui::DragValue::new(&mut self.settings.scrollback_lines).range(100..=200_000)).changed();
            });
            ui.separator();
            theme::section(ui, tr("Vidéo RDP", "RDP video"));
            let b = self.h264_backend.get_or_insert_with(kconnect_rdp::h264_backend).clone();
            ui.label(tf!("Décodage H.264 (EGFX) : {b}", "H.264 decoding (EGFX): {b}"));
            ui.separator();
            theme::section(ui, tr("Dossier de données", "Data folder"));
            ui.monospace(self.dd.root.display().to_string());
            ui.label(RichText::new(tr("Mode portable : créez un dossier « kconnect-data » (ou un fichier « kconnect.portable ») à côté de l'exécutable ; le même dossier sert sous Linux et Windows.", "Portable mode: create a \"kconnect-data\" folder (or a \"kconnect.portable\" file) next to the executable; the same folder works on Linux and Windows.")).size(12.0).color(theme::text_dim()));
        });
        if changed {
            if let Secrets::Vault(v) = &mut self.secrets {
                v.auto_lock = if self.settings.auto_lock_minutes == 0 { Duration::from_secs(u64::MAX / 4) } else { Duration::from_secs(60 * self.settings.auto_lock_minutes as u64) };
            }
            for t in self.tabs.iter_mut().filter_map(|t| t.as_term_mut()) {
                t.font_size = self.settings.terminal_font_size;
            }
            theme::apply(ui.ctx(), self.settings.terminal_font_size, theme::resolve(self.settings.theme, ui.ctx().system_theme()));
            if let Err(e) = self.settings.save(&self.dd) {
                self.toast(format!("{e}"), true);
            }
        }
        ui.add_space(8.0);
        self.backup_card(ui);
        if let Secrets::Vault(_) = &self.secrets {
            ui.add_space(8.0);
            egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
                theme::section(ui, tr("Coffre", "Vault"));
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.setf.new_master).password(true).hint_text(tr("nouveau mot de passe maître", "new master password")).desired_width(240.0));
                    if ui.button(tr("Changer le mot de passe maître", "Change master password")).clicked() {
                        let pw = std::mem::take(&mut self.setf.new_master);
                        if pw.chars().count() < 8 {
                            self.toasts.push((tr("8 caractères minimum", "8 characters minimum").into(), Instant::now(), true));
                        } else if let Secrets::Vault(v) = &mut self.secrets {
                            let r = v.change_password(&pw);
                            self.toasts.push((r.map(|_| tr("Mot de passe maître changé", "Master password changed").to_string()).unwrap_or_else(|e| e.to_string()), Instant::now(), false));
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.setf.export_path).hint_text(tr("fichier d'export", "export file")).desired_width(240.0));
                    ui.add(egui::TextEdit::singleline(&mut self.setf.export_pass).password(true).hint_text(tr("mot de passe d'export", "export password")).desired_width(180.0));
                    if ui.button(tr("Exporter le coffre chiffré", "Export encrypted vault")).clicked() {
                        let (p, pw) = (self.setf.export_path.clone(), std::mem::take(&mut self.setf.export_pass));
                        if let Secrets::Vault(v) = &mut self.secrets {
                            let r = v.export_to(std::path::Path::new(p.trim()), &pw);
                            self.toasts.push((r.map(|_| tr("Coffre exporté", "Vault exported").to_string()).unwrap_or_else(|e| e.to_string()), Instant::now(), false));
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.setf.import_path).hint_text(tr("coffre exporté à importer", "exported vault to import")).desired_width(240.0));
                    ui.add(egui::TextEdit::singleline(&mut self.setf.import_pass).password(true).hint_text(tr("mot de passe d'export", "export password")).desired_width(180.0));
                    if ui.button(tr("Importer", "Import")).clicked() {
                        let (p, pw) = (self.setf.import_path.clone(), std::mem::take(&mut self.setf.import_pass));
                        if let Secrets::Vault(v) = &mut self.secrets {
                            let r = v.import_from(std::path::Path::new(p.trim()), &pw);
                            self.toasts.push((r.map(|n| tf!("{n} secret(s) importé(s)", "{n} secret(s) imported"))
.unwrap_or_else(|e| e.to_string()), Instant::now(), false));
                        }
                    }
                });
            });
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DragItem {
    Conn(Uuid),
    Folder(Uuid),
}

pub(crate) enum TreeAction {
    Select(Sel),
    /// Demande de suppression : fenêtre de confirmation (connexion ou dossier).
    AskDelete(Sel),
    /// Plier / déplier un dossier.
    Toggle(Uuid),
    SetExpanded(Uuid, bool),
    ExpandAll(bool),
    Open(Uuid),
    Edit(Uuid),
    Duplicate(Uuid),
    Delete(Uuid),
    NewConn(Option<Uuid>),
    NewFolder(Option<Uuid>),
    EditFolder(Uuid),
    DeleteFolder(Uuid),
    Move(DragItem, Option<Uuid>),
}

/// Largeur d'un champ texte qui montre `hint` en entier (police du corps + marges intérieures du cadre et du curseur),
/// au moins `min` : l'indication n'est jamais tronquée par une ellipse, quelle que soit la langue.
pub fn hint_width(ui: &Ui, hint: &str, min: f32) -> f32 {
    let font = egui::TextStyle::Body.resolve(ui.style());
    let text = ui.fonts_mut(|f| f.layout_no_wrap(hint.to_string(), font, egui::Color32::WHITE).size().x);
    (text + 2.0 * ui.spacing().button_padding.x + 12.0).max(min).ceil()
}

pub fn forwards_to_text(f: &[Forward]) -> String {
    f.iter()
        .map(|f| {
            let bind = if f.bind_addr.is_empty() { f.bind_port.to_string() } else { format!("{}:{}", f.bind_addr, f.bind_port) };
            match f.kind {
                ForwardKind::Local => format!("L{bind}={}:{}", f.dest_host, f.dest_port),
                ForwardKind::Remote => format!("R{bind}={}:{}", f.dest_host, f.dest_port),
                ForwardKind::Dynamic => format!("D{bind}"),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn text_to_forwards(t: &str) -> Vec<Forward> {
    let joined = t.lines().map(str::trim).filter(|l| !l.is_empty()).map(|l| l.replace(' ', "")).map(|l| if l.starts_with('D') && !l.contains('=') { format!("{l}=") } else { l }).collect::<Vec<_>>().join(",");
    import::parse_port_forwardings(&joined)
}
