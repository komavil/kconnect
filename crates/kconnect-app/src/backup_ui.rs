//! Paramètres › « Sauvegarde de l'application » / « Application backup » : fichier `.kbak` chiffré qui contient
//! tout l'état de kconnect (voir `kconnect_core::appbackup`), distinct de l'export du coffre.
//!
//! - sauvegarde manuelle et planifiée (au démarrage, après déverrouillage, et/ou quotidienne à HH:MM tant que
//!   l'application tourne) vers un dossier (local, partage SMB monté ou chemin UNC, NFS monté) ou un serveur SFTP ;
//! - rétention des N sauvegardes de ce poste (défaut 14), bouton « Tester la destination », dernière réussite et
//!   dernier échec affichés (et dans la barre d'état) ;
//! - phrase de passe des sauvegardes planifiées et mot de passe SFTP gardés dans le coffre / trousseau, jamais
//!   réaffichés ;
//! - restauration (fichier ou liste de la destination) : contrôles, aperçu, sauvegarde automatique préalable de
//!   l'état courant dans `appbackup-pre-restore/`, puis rechargement complet.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use kconnect_core::appbackup::{self, BackupSettings, Decoded, DestKind, Summary};
use kconnect_core::model::Store;
use kconnect_core::paths::{DataDir, SecretBackendKind, Settings};
use kconnect_core::secrets::Secrets;
use kconnect_net::backup_dest::{Deposit, Dest, Listed};
use kconnect_net::ssh::{AuthMethod, HostKeyPolicy, SshTarget};
use kconnect_i18n::{tf, tr};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::app::{App, View};
use crate::theme;

/// Longueur minimale de la phrase de passe d'une sauvegarde.
pub const MIN_PASSPHRASE: usize = 8;

/// Source d'une restauration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    File(String),
    Dest(String),
}

enum Outcome {
    Backup { scheduled: bool, res: Result<(Deposit, Vec<String>, Vec<String>), String> },
    Test(Result<usize, String>),
    List(Result<Vec<Listed>, String>),
    Preview(Result<Arc<Decoded>, String>, Source),
    Restore(Result<RestoreDone, String>),
}

struct RestoreDone {
    pre_restore: String,
    report: appbackup::RestoreReport,
    keyring: Option<BTreeMap<String, String>>,
    ext_written: usize,
    ext_conflicts: Vec<String>,
}

/// État de la carte « Sauvegarde de l'application ».
#[derive(Default)]
pub struct BackupUi {
    pub passphrase: String,
    pub passphrase2: String,
    pub sftp_password: String,
    pub restore_path: String,
    pub restore_pass: String,
    pub listed: Vec<Listed>,
    pub preview: Option<(Arc<Decoded>, Summary, Source)>,
    pub confirm: bool,
    /// Dernier message de la carte (texte, erreur).
    pub message: Option<(String, bool)>,
    pending: Vec<(oneshot::Receiver<Outcome>, &'static str)>,
    startup_done: bool,
    last_check: Option<Instant>,
}

impl BackupUi {
    /// Une opération (sauvegarde, test, liste, aperçu, restauration) est en cours.
    pub fn busy(&self) -> bool {
        !self.pending.is_empty()
    }
    fn busy_with(&self, what: &str) -> bool {
        self.pending.iter().any(|p| p.1 == what)
    }
}

/// Date RFC 3339 en heure locale lisible.
pub fn local_time(s: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(s).map(|d| d.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M:%S").to_string()).unwrap_or_else(|_| s.to_string())
}

fn human_size(n: u64) -> String {
    if n >= 1 << 20 {
        format!("{:.1} Mio", n as f64 / (1u64 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{:.1} Kio", n as f64 / 1024.0)
    } else {
        tf!("{n} octets", "{n} bytes")
    }
}

/// Lit les secrets du trousseau système connus de kconnect (mode trousseau).
fn read_keyring(secrets: &mut Secrets, store: &Store) -> Option<BTreeMap<String, String>> {
    if !matches!(secrets, Secrets::Keyring) {
        return None;
    }
    let mut m = BTreeMap::new();
    for id in appbackup::keyring_secret_ids(store) {
        if let Ok(Some(v)) = secrets.get(&id) {
            m.insert(id, v);
        }
    }
    Some(m)
}

fn now_rfc3339() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

impl App {
    /// Destination configurée. `scheduled` : la clé d'hôte SFTP doit déjà être connue (aucune invite).
    fn backup_dest(&mut self, scheduled: bool) -> Result<Dest, String> {
        let b = self.settings.backup.clone();
        match b.dest {
            DestKind::Folder => {
                let f = b.folder.trim();
                if f.is_empty() {
                    return Err(tr("aucun dossier de destination", "no destination folder").into());
                }
                Ok(Dest::Folder(PathBuf::from(f)))
            }
            DestKind::Sftp => {
                if b.sftp_host.trim().is_empty() || b.sftp_user.trim().is_empty() {
                    return Err(tr("serveur SFTP ou utilisateur manquant", "SFTP server or user missing").into());
                }
                let mut auth = vec![];
                if let Some(kid) = b.sftp_key {
                    match crate::session::load_key(&self.store, &mut self.secrets, kid, None) {
                        Ok(k) => auth.push(AuthMethod::Key(Arc::new(k))),
                        Err(_) => return Err(tr("clé SSH de la destination illisible (phrase de passe ? clé absente ?)", "destination SSH key unreadable (passphrase? missing key?)").into()),
                    }
                }
                if b.sftp_has_password
                    && let Ok(Some(p)) = self.secrets.get(appbackup::SECRET_SFTP_PASSWORD)
                {
                    let p = Arc::new(Zeroizing::new(p));
                    auth.push(AuthMethod::Password(p.clone()));
                    auth.push(AuthMethod::KeyboardInteractive(p));
                }
                if !self.agent.keys().is_empty() {
                    auth.push(AuthMethod::Agent(self.agent.clone()));
                }
                if auth.is_empty() {
                    return Err(tr("ni clé SSH ni mot de passe pour la destination SFTP", "neither SSH key nor password for the SFTP destination").into());
                }
                let known_hosts = self.dd.known_hosts();
                let policy = if scheduled { HostKeyPolicy::KnownOnly { known_hosts } } else { HostKeyPolicy::Ask { known_hosts, prompts: self.hostkey_tx.clone() } };
                let target = SshTarget {
                    host: b.sftp_host.trim().to_string(),
                    port: b.sftp_port,
                    username: b.sftp_user.trim().to_string(),
                    auth,
                    policy,
                    keepalive: Some(Duration::from_secs(30)),
                    forward_agent: None,
                    proxy: None,
                };
                Ok(Dest::Sftp { target, dir: b.sftp_dir.trim().to_string() })
            }
        }
    }

    /// Dossiers à ne pas sauvegarder ni effacer en plus des exclusions fixes (destination placée dans le dossier
    /// de données).
    fn backup_extra_excluded(&self) -> Vec<PathBuf> {
        let b = &self.settings.backup;
        if b.dest == DestKind::Folder && !b.folder.trim().is_empty() {
            let p = PathBuf::from(b.folder.trim());
            if p.starts_with(&self.dd.root) {
                return vec![p];
            }
        }
        vec![]
    }

    fn spawn_outcome<F>(&mut self, what: &'static str, fut: F)
    where
        F: std::future::Future<Output = Outcome> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        self.rt.spawn(async move {
            let _ = tx.send(fut.await);
        });
        self.backupf.pending.push((rx, what));
    }

    /// Lance une sauvegarde. Manuelle : phrase saisie, sinon celle enregistrée. Planifiée : celle enregistrée.
    pub fn start_backup(&mut self, scheduled: bool) {
        if self.backupf.busy_with("backup") {
            return;
        }
        if scheduled {
            self.settings.backup.last_run = Some(now_rfc3339());
            let _ = self.settings.save(&self.dd);
        }
        let typed = (!scheduled && !self.backupf.passphrase.is_empty()).then(|| Zeroizing::new(self.backupf.passphrase.clone()));
        let pass = match typed {
            Some(p) if p.chars().count() < MIN_PASSPHRASE => Err(tf!("phrase de passe : {MIN_PASSPHRASE} caractères minimum", "passphrase: {MIN_PASSPHRASE} characters minimum")),
            Some(p) if !self.backupf.passphrase2.is_empty() && *p != self.backupf.passphrase2 => Err(tr("les deux phrases de passe diffèrent", "the two passphrases do not match").into()),
            Some(p) => Ok(p),
            None => match self.secrets.get(appbackup::SECRET_PASSPHRASE) {
                Ok(Some(p)) if !p.is_empty() => Ok(Zeroizing::new(p)),
                _ => Err(tr("aucune phrase de passe enregistrée pour les sauvegardes", "no passphrase saved for backups").into()),
            },
        };
        let dest = pass.and_then(|p| self.backup_dest(scheduled).map(|d| (p, d)));
        let (pass, dest) = match dest {
            Ok(x) => x,
            Err(e) => {
                self.finish_backup(scheduled, Err(e));
                return;
            }
        };
        let root = self.dd.root.clone();
        let extra = self.backup_extra_excluded();
        let keyring = read_keyring(&mut self.secrets, &self.store);
        let (ext, missing) = appbackup::collect_external_keys(&self.store);
        let keep = self.settings.backup.retention.max(1) as usize;
        let host = appbackup::hostname();
        self.spawn_outcome("backup", async move {
            let res = async {
                let made = tokio::task::spawn_blocking(move || appbackup::create(&root, &extra, keyring.as_ref(), &ext, &pass)).await.map_err(|e| e.to_string())?;
                let (name, bytes, skipped) = made.map_err(|e| e.to_string())?;
                let dep = dest.deposit(&name, bytes, &host, keep).await?;
                Ok((dep, skipped, missing))
            }
            .await;
            Outcome::Backup { scheduled, res }
        });
        self.backupf.message = Some((tr("Sauvegarde en cours…", "Backup in progress…").into(), false));
    }

    fn finish_backup(&mut self, scheduled: bool, res: Result<(Deposit, Vec<String>, Vec<String>), String>) {
        let b = &mut self.settings.backup;
        let what = if scheduled { tr("Sauvegarde planifiée", "Scheduled backup") } else { tr("Sauvegarde", "Backup") };
        match res {
            Ok((dep, skipped, missing)) => {
                b.last_success = Some(now_rfc3339());
                b.last_success_file = Some(dep.location.clone());
                b.last_error = None;
                b.last_error_at = None;
                let mut msg = tf!("{what} réussie : {}", "{what} succeeded: {}", dep.location);
                if !dep.removed.is_empty() {
                    msg += &tf!(" ({} ancienne(s) supprimée(s) par la rétention)", " ({} old one(s) removed by retention)", dep.removed.len());
                }
                if !skipped.is_empty() {
                    msg += &tf!(" ; fichiers verrouillés ignorés : {}", "; locked files skipped: {}", skipped.join(", "));
                }
                if !missing.is_empty() {
                    msg += &tf!(" ; fichiers de clés introuvables : {}", "; key files not found: {}", missing.join(", "));
                }
                self.backupf.message = Some((msg.clone(), false));
                self.toast(msg, false);
            }
            Err(e) => {
                b.last_error = Some(e.clone());
                b.last_error_at = Some(now_rfc3339());
                let msg = tf!("{what} en échec : {e}", "{what} failed: {e}");
                self.backupf.message = Some((msg.clone(), true));
                self.toast(msg, true);
            }
        }
        if let Err(e) = self.settings.save(&self.dd) {
            self.toast(format!("{e}"), true);
        }
    }

    /// Résultats des opérations en fond et déclenchement des sauvegardes planifiées. Appelé à chaque image.
    pub fn backup_tick(&mut self, unlocked: bool) {
        let mut done = vec![];
        self.backupf.pending.retain_mut(|(rx, _)| match rx.try_recv() {
            Ok(o) => {
                done.push(o);
                false
            }
            Err(oneshot::error::TryRecvError::Empty) => true,
            Err(_) => false,
        });
        for o in done {
            match o {
                Outcome::Backup { scheduled, res } => self.finish_backup(scheduled, res),
                Outcome::Test(r) => {
                    let m = match r {
                        Ok(n) => (tf!("Destination joignable et inscriptible ({n} sauvegarde(s) .kbak présente(s))", "Destination reachable and writable ({n} .kbak backup(s) present)"), false),
                        Err(e) => (tf!("Test de la destination en échec : {e}", "Destination test failed: {e}"), true),
                    };
                    self.backupf.message = Some(m);
                }
                Outcome::List(r) => match r {
                    Ok(l) => {
                        self.backupf.message = Some((tf!("{} sauvegarde(s) dans la destination", "{} backup(s) in the destination", l.len()), false));
                        self.backupf.listed = l;
                    }
                    Err(e) => self.backupf.message = Some((tf!("Liste impossible : {e}", "Cannot list: {e}"), true)),
                },
                Outcome::Preview(r, src) => match r {
                    Ok(d) => {
                        let s = d.summary();
                        self.backupf.preview = Some((d, s, src));
                        self.backupf.confirm = false;
                        self.backupf.message = None;
                    }
                    Err(e) => {
                        self.backupf.preview = None;
                        self.backupf.message = Some((tf!("Sauvegarde refusée : {e}", "Backup refused: {e}"), true));
                    }
                },
                Outcome::Restore(r) => self.finish_restore(r),
            }
        }
        if !self.backupf.pending.is_empty() {
            self.backupf.last_check = None;
        }
        if !unlocked || self.backupf.busy() {
            return;
        }
        let b = &self.settings.backup;
        if !self.backupf.startup_done {
            self.backupf.startup_done = true;
            if b.on_start {
                self.start_backup(true);
                return;
            }
        }
        if b.daily && self.backupf.last_check.is_none_or(|t| t.elapsed() >= Duration::from_secs(20)) {
            self.backupf.last_check = Some(Instant::now());
            if appbackup::daily_due(chrono::Local::now(), &b.daily_time, b.last_run.as_deref()) {
                self.start_backup(true);
            }
        }
    }

    fn start_preview(&mut self, src: Source) {
        let pass = Zeroizing::new(self.backupf.restore_pass.clone());
        if pass.is_empty() {
            self.backupf.message = Some((tr("Saisissez la phrase de passe de la sauvegarde", "Enter the backup passphrase").into(), true));
            return;
        }
        let dest = match &src {
            Source::Dest(_) => match self.backup_dest(false) {
                Ok(d) => Some(d),
                Err(e) => {
                    self.backupf.message = Some((e, true));
                    return;
                }
            },
            Source::File(_) => None,
        };
        self.backupf.preview = None;
        self.backupf.message = Some((tr("Lecture et vérification de la sauvegarde…", "Reading and checking the backup…").into(), false));
        self.spawn_outcome("preview", async move {
            let res = async {
                let bytes = match dest {
                    Some(d) => d.fetch(match &src {
                        Source::Dest(n) | Source::File(n) => n,
                    })
                    .await?,
                    None => match &src {
                        Source::File(p) | Source::Dest(p) => tokio::fs::read(p.trim()).await.map_err(|e| format!("{} : {e}", p.trim()))?,
                    },
                };
                let d = tokio::task::spawn_blocking(move || appbackup::decode(&bytes, &pass, appbackup::VERSION)).await.map_err(|e| e.to_string())?;
                d.map(Arc::new).map_err(|e| e.to_string())
            }
            .await;
            Outcome::Preview(res, src)
        });
    }

    fn start_restore(&mut self) {
        let Some((dec, _, _)) = self.backupf.preview.clone() else { return };
        let pass = Zeroizing::new(self.backupf.restore_pass.clone());
        // plus aucune session ouverte pendant la restauration (fichiers du moteur web, known_hosts…)
        for t in &mut self.tabs {
            t.close();
        }
        self.tabs.clear();
        self.active_tab = 0;
        self.pangolin_disconnect();
        let root = self.dd.root.clone();
        let extra = self.backup_extra_excluded();
        let keyring = read_keyring(&mut self.secrets, &self.store);
        let (ext, _) = appbackup::collect_external_keys(&self.store);
        let keep = self.settings.backup.retention.max(1) as usize;
        let host = appbackup::hostname();
        self.backupf.message = Some((tr("Restauration en cours…", "Restore in progress…").into(), false));
        self.spawn_outcome("restore", async move {
            let res = tokio::task::spawn_blocking(move || -> Result<RestoreDone, String> {
                // 1. sauvegarde automatique de l'état courant (chiffrée avec la phrase de la sauvegarde restaurée)
                let (name, bytes, _) = appbackup::create(&root, &extra, keyring.as_ref(), &ext, &pass).map_err(|e| tf!("sauvegarde préalable : {e}", "prior backup: {e}"))?;
                let pre_dir = root.join(appbackup::PRE_RESTORE_DIR);
                std::fs::create_dir_all(&pre_dir).map_err(|e| format!("{} : {e}", pre_dir.display()))?;
                let pre = pre_dir.join(&name);
                kconnect_core::vault::atomic_write(&pre, &bytes).map_err(|e| tf!("sauvegarde préalable : {e}", "prior backup: {e}"))?;
                let names: Vec<String> = std::fs::read_dir(&pre_dir).map(|rd| rd.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default();
                for old in appbackup::retention(&names, &host, keep) {
                    let _ = std::fs::remove_file(pre_dir.join(old));
                }
                // 2. dossier de données remis exactement dans l'état de la sauvegarde
                let report = appbackup::restore_files(&root, &dec, &extra).map_err(|e| e.to_string())?;
                let (ext_written, ext_conflicts) = appbackup::restore_external_keys(&dec.external_keys().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
                Ok(RestoreDone { pre_restore: pre.display().to_string(), report, keyring: dec.keyring().map_err(|e| e.to_string())?, ext_written, ext_conflicts })
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);
            Outcome::Restore(res)
        });
    }

    fn finish_restore(&mut self, r: Result<RestoreDone, String>) {
        let done = match r {
            Ok(d) => d,
            Err(e) => {
                let m = tf!("Restauration en échec : {e}", "Restore failed: {e}");
                self.backupf.message = Some((m.clone(), true));
                self.toast(m, true);
                return;
            }
        };
        // rechargement complet : réglages, connexions, coffre (verrouillé : mot de passe maître de la sauvegarde) ;
        // l'historique des sauvegardes de ce poste (dernière réussite / dernier échec) est conservé
        let prev = self.settings.backup.clone();
        self.reload_from_disk();
        {
            let b = &mut self.settings.backup;
            b.last_run = prev.last_run.max(b.last_run.take());
            b.last_success = prev.last_success;
            b.last_success_file = prev.last_success_file;
            b.last_error = prev.last_error;
            b.last_error_at = prev.last_error_at;
        }
        if let Err(e) = self.settings.save(&self.dd) {
            self.toast(format!("{e}"), true);
        }
        let mut keyring_note = String::new();
        if let Some(k) = &done.keyring {
            if matches!(self.secrets, Secrets::Keyring) {
                let failed = k.iter().filter(|(id, v)| self.secrets.set(id, v).is_err()).count();
                keyring_note = tf!(" ; {} secret(s) remis dans le trousseau", " ; {} secret(s) put back in the keyring", k.len() - failed);
                if failed > 0 {
                    keyring_note += &tf!(" ({failed} en échec)", " ({failed} failed)");
                }
            } else if !k.is_empty() {
                keyring_note = tf!(" ; {} secret(s) du trousseau non remis (mode coffre)", " ; {} keyring secret(s) not put back (vault mode)", k.len());
            }
        }
        let mut m = tf!(
            "Restauration terminée : {} fichier(s) écrit(s), {} supprimé(s){keyring_note}. État précédent sauvegardé : {}",
            "Restore complete: {} file(s) written, {} removed{keyring_note}. Previous state saved: {}",
            done.report.written,
            done.report.removed,
            done.pre_restore
        );
        if done.ext_written > 0 {
            m += &tf!(" ; {} fichier(s) de clé recréé(s)", " ; {} key file(s) recreated", done.ext_written);
        }
        if !done.ext_conflicts.is_empty() {
            m += &tf!(" ; fichiers de clé existants et différents, laissés en place : {}", " ; existing and different key files left in place: {}", done.ext_conflicts.join(", "));
        }
        self.backupf.preview = None;
        self.backupf.confirm = false;
        self.backupf.restore_pass.clear();
        self.backupf.message = Some((m.clone(), false));
        self.toast(m, false);
    }

    /// Relit réglages, connexions et coffre depuis le dossier de données (après une restauration).
    fn reload_from_disk(&mut self) {
        self.settings = Settings::load(&self.dd);
        kconnect_i18n::set(self.settings.language.resolve());
        self.store = Store::load(&self.dd.connections()).unwrap_or_default();
        self.secrets = new_secrets(&self.dd, &self.settings);
        self.sel = None;
        self.conn_editor = None;
        self.folder_editor = None;
        self.prompt = None;
        self.h264_backend = None;
        self.view = View::Settings;
        self.backupf.startup_done = true; // pas de sauvegarde « au démarrage » déclenchée par la restauration
    }

    // --------------------------------------------------------------- vue ---

    /// Carte « Sauvegarde de l'application » des Paramètres.
    pub fn backup_card(&mut self, ui: &mut Ui) {
        let mut changed = false;
        egui::Frame::new().fill(theme::card()).inner_margin(12.0).corner_radius(4.0).show(ui, |ui| {
            theme::section(ui, tr("Sauvegarde de l'application", "Application backup"));
            ui.label(RichText::new(tr(
                "Fichier .kbak chiffré (AES-256-GCM, clé scrypt) qui contient tout l'état de kconnect : connexions et dossiers, identifiants, clés, coffre chiffré, réglages, known_hosts, certificats acceptés, journaux, données de l'onglet Web, secrets du trousseau système et fichiers de clés importées par référence. Ce n'est pas l'export du coffre (secrets seuls) : la restauration remet kconnect exactement dans l'état sauvegardé.",
                "Encrypted .kbak file (AES-256-GCM, scrypt key) holding the whole kconnect state: connections and folders, credentials, keys, encrypted vault, settings, known_hosts, accepted certificates, logs, Web tab data, system keyring secrets and key files imported by reference. This is not the vault export (secrets only): restoring puts kconnect back exactly in the saved state.",
            )).size(12.0).color(theme::text_dim()));
            ui.add_space(4.0);
            // dernier état
            let b = self.settings.backup.clone();
            match (&b.last_success, &b.last_success_file) {
                (Some(t), f) => {
                    ui.label(RichText::new(tf!("Dernière réussite : {} — {}", "Last success: {} — {}", local_time(t), f.clone().unwrap_or_default())).color(theme::ok()));
                }
                (None, _) => {
                    ui.label(RichText::new(tr("Aucune sauvegarde réussie pour l'instant.", "No successful backup yet.")).color(theme::warn()));
                }
            }
            if let (Some(e), Some(t)) = (&b.last_error, &b.last_error_at) {
                ui.label(RichText::new(tf!("Dernier échec : {} — {e}", "Last failure: {} — {e}", local_time(t))).color(theme::err()));
            }
            ui.separator();

            // destination
            ui.label(RichText::new(tr("Destination", "Destination")).strong());
            ui.horizontal(|ui| {
                changed |= ui.radio_value(&mut self.settings.backup.dest, DestKind::Folder, tr("Dossier (local, partage SMB monté ou UNC, NFS monté)", "Folder (local, mounted SMB share or UNC, mounted NFS)")).changed();
                changed |= ui.radio_value(&mut self.settings.backup.dest, DestKind::Sftp, "SFTP").changed();
            });
            match self.settings.backup.dest {
                DestKind::Folder => {
                    ui.horizontal(|ui| {
                        ui.label(tr("Dossier", "Folder"));
                        let hint = if cfg!(windows) { r"\\nas01\sauvegardes\kconnect" } else { "/mnt/nas/sauvegardes/kconnect" };
                        changed |= ui.add(egui::TextEdit::singleline(&mut self.settings.backup.folder).hint_text(hint).desired_width(420.0)).changed();
                    });
                    ui.label(RichText::new(tr(
                        "SMB : chemin UNC (Windows) ou partage monté (Linux : mount -t cifs, gio/GVfs). NFS : dossier monté. Le fichier est écrit en .part puis renommé.",
                        "SMB: UNC path (Windows) or mounted share (Linux: mount -t cifs, gio/GVfs). NFS: mounted folder. The file is written as .part then renamed.",
                    )).size(12.0).color(theme::text_dim()));
                }
                DestKind::Sftp => {
                    ui.horizontal(|ui| {
                        ui.label(tr("Serveur", "Server"));
                        changed |= ui.add(egui::TextEdit::singleline(&mut self.settings.backup.sftp_host).hint_text("nas01.exemple.lan").desired_width(200.0)).changed();
                        ui.label("Port");
                        changed |= ui.add(egui::DragValue::new(&mut self.settings.backup.sftp_port).range(1..=65535)).changed();
                        ui.label(tr("Utilisateur", "User"));
                        changed |= ui.add(egui::TextEdit::singleline(&mut self.settings.backup.sftp_user).desired_width(120.0)).changed();
                    });
                    ui.horizontal(|ui| {
                        ui.label(tr("Dossier distant", "Remote folder"));
                        changed |= ui.add(egui::TextEdit::singleline(&mut self.settings.backup.sftp_dir).hint_text(tr("sauvegardes/kconnect (créé s'il manque)", "backups/kconnect (created if missing)")).desired_width(300.0)).changed();
                    });
                    ui.horizontal(|ui| {
                        ui.label(tr("Clé SSH", "SSH key"));
                        let before = self.settings.backup.sftp_key;
                        App::key_combo(ui, "bk-key", &self.store, &mut self.settings.backup.sftp_key);
                        changed |= before != self.settings.backup.sftp_key;
                    });
                    ui.horizontal(|ui| {
                        if self.settings.backup.sftp_has_password {
                            ui.label(RichText::new(tr("Mot de passe enregistré (chiffré, jamais réaffiché)", "Password saved (encrypted, never shown again)")).color(theme::ok()));
                            if ui.button(tr("Effacer le mot de passe", "Clear password")).clicked() {
                                let _ = self.secrets.delete(appbackup::SECRET_SFTP_PASSWORD);
                                self.settings.backup.sftp_has_password = false;
                                changed = true;
                            }
                        } else {
                            ui.add(egui::TextEdit::singleline(&mut self.backupf.sftp_password).password(true).hint_text(tr("mot de passe (facultatif avec une clé)", "password (optional with a key)")).desired_width(240.0));
                            if ui.button(tr("Enregistrer le mot de passe", "Save password")).clicked() && !self.backupf.sftp_password.is_empty() {
                                let pw = Zeroizing::new(std::mem::take(&mut self.backupf.sftp_password));
                                match self.secrets.set(appbackup::SECRET_SFTP_PASSWORD, &pw) {
                                    Ok(()) => {
                                        self.settings.backup.sftp_has_password = true;
                                        changed = true;
                                    }
                                    Err(e) => self.backupf.message = Some((e.to_string(), true)),
                                }
                            }
                        }
                    });
                    ui.label(RichText::new(tr(
                        "Clé d'hôte : acceptée une fois par « Tester la destination » ; une sauvegarde planifiée refuse une clé inconnue ou changée.",
                        "Host key: accepted once through \"Test destination\"; a scheduled backup refuses an unknown or changed key.",
                    )).size(12.0).color(theme::text_dim()));
                }
            }
            ui.horizontal(|ui| {
                ui.label(tr("Rétention (sauvegardes de ce poste gardées)", "Retention (backups of this computer kept)"));
                changed |= ui.add(egui::DragValue::new(&mut self.settings.backup.retention).range(1..=999)).changed();
                let busy = self.backupf.busy_with("test");
                if ui.add_enabled(!busy, egui::Button::new(tr("Tester la destination", "Test destination"))).clicked() {
                    match self.backup_dest(false) {
                        Ok(d) => {
                            self.backupf.message = Some((tr("Test de la destination…", "Testing the destination…").into(), false));
                            self.spawn_outcome("test", async move { Outcome::Test(d.test().await) });
                        }
                        Err(e) => self.backupf.message = Some((e, true)),
                    }
                }
            });
            ui.separator();

            // phrase de passe et planification
            ui.label(RichText::new(tr("Phrase de passe et planification", "Passphrase and schedule")).strong());
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.backupf.passphrase).password(true).hint_text(tr("phrase de passe", "passphrase")).desired_width(200.0));
                ui.add(egui::TextEdit::singleline(&mut self.backupf.passphrase2).password(true).hint_text(tr("confirmation", "confirm")).desired_width(200.0));
                if ui.button(tr("Enregistrer pour les planifiées", "Save for scheduled backups")).clicked() {
                    let (p, p2) = (Zeroizing::new(std::mem::take(&mut self.backupf.passphrase)), Zeroizing::new(std::mem::take(&mut self.backupf.passphrase2)));
                    if p.chars().count() < MIN_PASSPHRASE {
                        self.backupf.message = Some((tf!("Phrase de passe : {MIN_PASSPHRASE} caractères minimum", "Passphrase: {MIN_PASSPHRASE} characters minimum"), true));
                    } else if *p != *p2 {
                        self.backupf.message = Some((tr("Les deux phrases de passe diffèrent", "The two passphrases do not match").into(), true));
                    } else {
                        match self.secrets.set(appbackup::SECRET_PASSPHRASE, &p) {
                            Ok(()) => {
                                self.settings.backup.has_passphrase = true;
                                changed = true;
                                self.backupf.message = Some((tr("Phrase de passe enregistrée (chiffrée)", "Passphrase saved (encrypted)").into(), false));
                            }
                            Err(e) => self.backupf.message = Some((e.to_string(), true)),
                        }
                    }
                }
            });
            ui.horizontal(|ui| {
                if self.settings.backup.has_passphrase {
                    let where_ = if matches!(self.secrets, Secrets::Keyring) { tr("dans le trousseau système", "in the system keyring") } else { tr("dans le coffre chiffré", "in the encrypted vault") };
                    ui.label(RichText::new(tf!("Phrase de passe enregistrée {where_}, jamais réaffichée. Sans elle, une sauvegarde est irrécupérable : notez-la ailleurs.", "Passphrase saved {where_}, never shown again. Without it a backup cannot be recovered: write it down elsewhere.")).size(12.0).color(theme::text_dim()));
                    if ui.button(tr("Oublier", "Forget")).clicked() {
                        let _ = self.secrets.delete(appbackup::SECRET_PASSPHRASE);
                        self.settings.backup.has_passphrase = false;
                        changed = true;
                    }
                } else {
                    ui.label(RichText::new(tr("Aucune phrase de passe enregistrée : les sauvegardes planifiées ne peuvent pas tourner.", "No passphrase saved: scheduled backups cannot run.")).size(12.0).color(theme::warn()));
                }
            });
            ui.horizontal(|ui| {
                changed |= ui.checkbox(&mut self.settings.backup.on_start, tr("Au démarrage (après déverrouillage)", "At startup (after unlocking)")).changed();
                changed |= ui.checkbox(&mut self.settings.backup.daily, tr("Chaque jour à", "Every day at")).changed();
                let ok = appbackup::parse_hhmm(&self.settings.backup.daily_time).is_some();
                let r = ui.add(egui::TextEdit::singleline(&mut self.settings.backup.daily_time).desired_width(60.0).text_color_opt((!ok).then(theme::err)));
                changed |= r.changed();
                ui.label(RichText::new(tr("(heure locale, tant que kconnect tourne ; rattrapée au lancement suivant si l'heure est passée)", "(local time, while kconnect runs; caught up at next launch if the time has passed)")).size(12.0).color(theme::text_dim()));
            });
            ui.horizontal(|ui| {
                let busy = self.backupf.busy_with("backup");
                let label = if busy { tr("Sauvegarde en cours…", "Backup in progress…") } else { tr("Sauvegarder maintenant", "Back up now") };
                if ui.add_enabled(!busy, egui::Button::new(label).fill(theme::accent_dark())).clicked() {
                    self.start_backup(false);
                }
                ui.label(RichText::new(tr("Phrase saisie ci-dessus, sinon celle enregistrée.", "Passphrase typed above, otherwise the saved one.")).size(12.0).color(theme::text_dim()));
            });
            ui.separator();

            // restauration
            self.restore_ui(ui, true);
        });
        if changed && let Err(e) = self.settings.save(&self.dd) {
            self.toast(format!("{e}"), true);
        }
    }

    /// Partie « Restaurer ». `with_dest` : propose aussi la liste de la destination.
    pub fn restore_ui(&mut self, ui: &mut Ui, with_dest: bool) {
        ui.label(RichText::new(tr("Restaurer une sauvegarde", "Restore a backup")).strong());
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut self.backupf.restore_path).hint_text(tr("fichier .kbak", ".kbak file")).desired_width(320.0));
            ui.add(egui::TextEdit::singleline(&mut self.backupf.restore_pass).password(true).hint_text(tr("phrase de passe de la sauvegarde", "backup passphrase")).desired_width(200.0));
            let busy = self.backupf.busy_with("preview");
            if ui.add_enabled(!busy && !self.backupf.restore_path.trim().is_empty(), egui::Button::new(tr("Vérifier et afficher l'aperçu", "Check and preview"))).clicked() {
                let p = self.backupf.restore_path.clone();
                self.start_preview(Source::File(p));
            }
        });
        if with_dest {
            ui.horizontal(|ui| {
                let busy = self.backupf.busy_with("list");
                if ui.add_enabled(!busy, egui::Button::new(tr("Lister la destination", "List destination"))).clicked() {
                    match self.backup_dest(false) {
                        Ok(d) => self.spawn_outcome("list", async move { Outcome::List(d.list().await) }),
                        Err(e) => self.backupf.message = Some((e, true)),
                    }
                }
            });
            let mut pick = None;
            if !self.backupf.listed.is_empty() {
                egui::ScrollArea::vertical().id_salt("bk-list").max_height(160.0).show(ui, |ui| {
                    egui::Grid::new("bk-grid").striped(true).num_columns(3).show(ui, |ui| {
                        for l in &self.backupf.listed {
                            ui.monospace(&l.name);
                            ui.label(human_size(l.size));
                            if ui.button(tr("Aperçu", "Preview")).clicked() {
                                pick = Some(l.name.clone());
                            }
                            ui.end_row();
                        }
                    });
                });
            }
            if let Some(n) = pick {
                self.start_preview(Source::Dest(n));
            }
        }
        let mut restore = false;
        if let Some((_, s, src)) = self.backupf.preview.clone() {
            egui::Frame::new().fill(theme::card_hi()).inner_margin(10.0).corner_radius(4.0).show(ui, |ui| {
                let src = match src {
                    Source::File(p) => p.clone(),
                    Source::Dest(n) => n.clone(),
                };
                ui.label(RichText::new(tf!("Sauvegarde valide : {src}", "Valid backup: {src}")).color(theme::ok()));
                egui::Grid::new("bk-preview").num_columns(2).show(ui, |ui| {
                    ui.label(tr("Application / version", "Application / version"));
                    ui.label(tf!("{} {} (installée : {})", "{} {} (installed: {})", s.app, s.version, appbackup::VERSION));
                    ui.end_row();
                    ui.label(tr("Créée le / poste", "Created on / computer"));
                    ui.label(format!("{} — {}", local_time(&s.created), s.host));
                    ui.end_row();
                    ui.label(tr("Contenu", "Contents"));
                    ui.label(tf!(
                        "{} fichier(s), {} ; {} connexion(s), {} dossier(s), {} identifiant(s), {} clé(s)",
                        "{} file(s), {}; {} connection(s), {} folder(s), {} credential(s), {} key(s)",
                        s.files,
                        human_size(s.bytes),
                        s.connections,
                        s.folders,
                        s.credentials,
                        s.keys
                    ));
                    ui.end_row();
                    ui.label(tr("Secrets", "Secrets"));
                    let v = if s.vault { tr("coffre chiffré inclus", "encrypted vault included") } else { tr("pas de coffre", "no vault") };
                    ui.label(tf!("{v} ; {} secret(s) du trousseau ; {} fichier(s) de clé externe", "{v}; {} keyring secret(s); {} external key file(s)", s.keyring_secrets, s.external_keys));
                    ui.end_row();
                });
                ui.label(RichText::new(tr(
                    "La restauration ferme les onglets, sauvegarde d'abord l'état actuel dans « appbackup-pre-restore » (même phrase de passe), puis remplace tout le dossier de données. Le coffre restauré s'ouvre avec le mot de passe maître de la sauvegarde.",
                    "Restoring closes the tabs, first saves the current state in \"appbackup-pre-restore\" (same passphrase), then replaces the whole data folder. The restored vault opens with the backup's master password.",
                )).size(12.0).color(theme::warn()));
                ui.horizontal(|ui| {
                    ui.checkbox(&mut self.backupf.confirm, tr("Je remplace l'état actuel de kconnect", "I replace the current kconnect state"));
                    let busy = self.backupf.busy_with("restore");
                    if ui.add_enabled(self.backupf.confirm && !busy, egui::Button::new(tr("Restaurer", "Restore")).fill(theme::accent_dark())).clicked() {
                        restore = true;
                    }
                });
            });
        }
        if restore {
            self.start_restore();
        }
        if let Some((m, err)) = &self.backupf.message {
            ui.label(RichText::new(m).color(if *err { theme::err() } else { theme::text() }));
        }
    }

    /// Texte court pour la barre d'état.
    pub fn backup_status_short(&self) -> Option<(String, bool)> {
        let b: &BackupSettings = &self.settings.backup;
        if !b.on_start && !b.daily && b.last_success.is_none() && b.last_error.is_none() {
            return None;
        }
        let fail_newer = match (&b.last_error_at, &b.last_success) {
            (Some(e), Some(s)) => e > s,
            (Some(_), None) => true,
            _ => false,
        };
        if fail_newer {
            return Some((tr("Sauvegarde : échec (voir Paramètres)", "Backup: failed (see Settings)").into(), true));
        }
        b.last_success.as_ref().map(|t| (tf!("Sauvegarde : {}", "Backup: {}", local_time(t)), false)).or_else(|| Some((tr("Sauvegarde : jamais", "Backup: never").into(), true)))
    }
}

/// Accès aux secrets selon les réglages (mêmes règles qu'au démarrage).
pub fn new_secrets(dd: &DataDir, settings: &Settings) -> Secrets {
    match settings.secret_backend {
        SecretBackendKind::Keyring => Secrets::Keyring,
        SecretBackendKind::Vault => {
            let mut v = kconnect_core::vault::Vault::new(dd.vault());
            v.auto_lock = if settings.auto_lock_minutes == 0 { Duration::from_secs(u64::MAX / 4) } else { Duration::from_secs(60 * settings.auto_lock_minutes as u64) };
            Secrets::Vault(v)
        }
    }
}
