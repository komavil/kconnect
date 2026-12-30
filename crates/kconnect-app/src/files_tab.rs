//! Onglet fichiers : double panneau local / distant (SFTP, FTP, FTPES, FTPS), file de
//! transferts avec progression, reprise et annulation, glisser-déposer entre panneaux et
//! depuis le gestionnaire de fichiers du système.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::SystemTime;

use egui::{RichText, Ui};
use kconnect_net::files::{self, Entry, FsError, FtpFs, FtpTarget, RemoteFs, SftpFs};
use kconnect_net::queue::{Direction, FsFactory, JobStatus, Queue};
use kconnect_net::ssh::{SshSession, SshTarget};
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use uuid::Uuid;

use kconnect_i18n::{tf, tr};

use crate::term_tab::Status;
use crate::theme;

type SharedFs = Arc<tokio::sync::Mutex<Box<dyn RemoteFs>>>;

pub struct Opened {
    fs: Box<dyn RemoteFs>,
    home: String,
    factory: FsFactory,
}

#[derive(Debug, Clone)]
pub struct CertPrompt {
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    pub changed: bool,
}

enum OpenErr {
    Msg(String),
    Cert(CertPrompt),
}

impl From<FsError> for OpenErr {
    fn from(e: FsError) -> Self {
        match e {
            FsError::CertUnknown { host, port, fingerprint } => OpenErr::Cert(CertPrompt { host, port, fingerprint, changed: false }),
            FsError::CertChanged { host, port, fingerprint } => OpenErr::Cert(CertPrompt { host, port, fingerprint, changed: true }),
            e => OpenErr::Msg(e.to_string()),
        }
    }
}

#[derive(Clone)]
enum Source {
    Session(Arc<SshSession>),
    Ssh(Box<SshTarget>),
    Ftp(Box<FtpTarget>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Local,
    Remote,
}

#[derive(Debug, Clone)]
pub struct DragFiles {
    pub side: Side,
    pub names: Vec<String>,
}

enum Edit {
    Mkdir(Side, String),
    Rename(Side, String, String),
    Delete(Side, Vec<String>),
}

pub struct FilesTab {
    pub id: Uuid,
    pub conn_id: Option<Uuid>,
    pub title: String,
    pub status: Status,
    rt: Handle,
    source: Source,
    known_certs: PathBuf,
    pending: Option<oneshot::Receiver<Result<Opened, OpenErr>>>,
    fs: Option<SharedFs>,
    pub queue: Option<Queue>,
    pub cert_prompt: Option<CertPrompt>,
    pub local_dir: PathBuf,
    pub local_entries: Vec<Entry>,
    local_sel: BTreeSet<String>,
    local_edit: String,
    pub remote_dir: String,
    pub remote_entries: Vec<Entry>,
    remote_sel: BTreeSet<String>,
    remote_edit: String,
    list_rx: Option<oneshot::Receiver<Result<(String, Vec<Entry>), String>>>,
    op_rx: Vec<oneshot::Receiver<Result<String, String>>>,
    pub log: Vec<(String, bool)>,
    done_seen: usize,
    edit: Option<Edit>,
    pub resume: bool,
    pub start_remote: Option<String>,
}

impl FilesTab {
    fn new(title: &str, conn_id: Option<Uuid>, rt: Handle, source: Source, known_certs: PathBuf) -> Self {
        let home = directories::UserDirs::new().map(|u| u.home_dir().to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
        let mut t = Self {
            id: Uuid::new_v4(),
            conn_id,
            title: title.into(),
            status: Status::Connecting,
            rt,
            source,
            known_certs,
            pending: None,
            fs: None,
            queue: None,
            cert_prompt: None,
            local_edit: home.display().to_string(),
            local_dir: home,
            local_entries: vec![],
            local_sel: BTreeSet::new(),
            remote_dir: String::new(),
            remote_entries: vec![],
            remote_sel: BTreeSet::new(),
            remote_edit: String::new(),
            list_rx: None,
            op_rx: vec![],
            log: vec![],
            done_seen: 0,
            edit: None,
            resume: true,
            start_remote: None,
        };
        t.refresh_local();
        t.start();
        t
    }

    /// SFTP sur une session SSH déjà ouverte (bouton « SFTP » d'un onglet terminal).
    pub fn from_session(title: &str, conn_id: Option<Uuid>, rt: Handle, ssh: Arc<SshSession>, known_certs: PathBuf) -> Self {
        Self::new(title, conn_id, rt, Source::Session(ssh), known_certs)
    }

    pub fn sftp(title: &str, conn_id: Option<Uuid>, rt: Handle, target: SshTarget, known_certs: PathBuf) -> Self {
        Self::new(title, conn_id, rt, Source::Ssh(Box::new(target)), known_certs)
    }

    pub fn ftp(title: &str, conn_id: Option<Uuid>, rt: Handle, target: FtpTarget, known_certs: PathBuf) -> Self {
        Self::new(title, conn_id, rt, Source::Ftp(Box::new(target)), known_certs)
    }

    /// État résumé (diagnostic des tests).
    pub fn debug_state(&self) -> String {
        let jobs: Vec<String> = self.queue.as_ref().map(|q| q.jobs().iter().map(|j| format!("{} {:?}", j.remote, j.status())).collect()).unwrap_or_default();
        format!("sel local {:?} distant {:?} ; file {:?} ; journal {:?}", self.local_sel, self.remote_sel, jobs, self.log)
    }

    pub fn set_local_dir(&mut self, dir: PathBuf) {
        self.local_dir = dir;
        self.local_edit = self.local_dir.display().to_string();
        self.refresh_local();
    }

    fn start(&mut self) {
        let (tx, rx) = oneshot::channel();
        let source = self.source.clone();
        self.status = Status::Connecting;
        self.rt.spawn(async move {
            let r = async {
                let factory: FsFactory = match &source {
                    Source::Session(s) => {
                        let s = s.clone();
                        Arc::new(move || {
                            let s = s.clone();
                            Box::pin(async move { Ok(Box::new(SftpFs::open(s).await?) as Box<dyn RemoteFs>) })
                        })
                    }
                    Source::Ssh(t) => {
                        let s = Arc::new(SshSession::connect(t).await.map_err(|e| OpenErr::Msg(e.to_string()))?);
                        Arc::new(move || {
                            let s = s.clone();
                            Box::pin(async move { Ok(Box::new(SftpFs::open(s).await?) as Box<dyn RemoteFs>) })
                        })
                    }
                    Source::Ftp(t) => {
                        let t = (**t).clone();
                        Arc::new(move || {
                            let t = t.clone();
                            Box::pin(async move { Ok(Box::new(FtpFs::connect(t).await?) as Box<dyn RemoteFs>) })
                        })
                    }
                };
                let mut fs = factory().await?;
                let home = fs.home().await?;
                Ok::<_, OpenErr>(Opened { fs, home, factory })
            }
            .await;
            let _ = tx.send(r);
        });
        self.pending = Some(rx);
    }

    fn logmsg(&mut self, msg: impl Into<String>, err: bool) {
        self.log.push((msg.into(), err));
        if self.log.len() > 200 {
            self.log.remove(0);
        }
    }

    pub fn refresh_local(&mut self) {
        match files::list_local(&self.local_dir) {
            Ok(v) => self.local_entries = v,
            Err(e) => {
                let msg = format!("{} : {e}", self.local_dir.display());
                self.logmsg(msg, true);
            }
        }
        self.local_sel.retain(|n| self.local_entries.iter().any(|e| &e.name == n));
    }

    pub fn refresh_remote(&mut self, dir: String) {
        let Some(fs) = self.fs.clone() else { return };
        let (tx, rx) = oneshot::channel();
        self.rt.spawn(async move {
            let r = fs.lock().await.list(&dir).await.map(|v| (dir.clone(), v)).map_err(|e| format!("{dir} : {e}"));
            let _ = tx.send(r);
        });
        self.list_rx = Some(rx);
    }

    fn remote_op(&mut self, f: impl FnOnce(SharedFs) -> futures_like::BoxFut + Send + 'static) {
        let Some(fs) = self.fs.clone() else { return };
        let (tx, rx) = oneshot::channel();
        self.rt.spawn(async move {
            let _ = tx.send(f(fs).await);
        });
        self.op_rx.push(rx);
    }

    /// Pompe les résultats asynchrones ; `true` si l'affichage doit être rafraîchi.
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        if let Some(rx) = &mut self.pending {
            match rx.try_recv() {
                Ok(Ok(o)) => {
                    self.pending = None;
                    let kind = o.fs.kind();
                    self.fs = Some(Arc::new(tokio::sync::Mutex::new(o.fs)));
                    let factory = o.factory;
                    let q = {
                        let _g = self.rt.enter();
                        Queue::start(factory, 2)
                    };
                    self.queue = Some(q);
                    self.status = Status::Connected;
                    self.logmsg(tf!("{kind} connecté, dossier distant {}", "{kind} connected, remote folder {}", o.home), false);
                    let start = self.start_remote.take().unwrap_or(o.home);
                    self.remote_edit = start.clone();
                    self.refresh_remote(start);
                    changed = true;
                }
                Ok(Err(OpenErr::Cert(c))) => {
                    self.pending = None;
                    self.status = Status::Error(tr("certificat à valider", "certificate to be validated").into());
                    self.cert_prompt = Some(c);
                    changed = true;
                }
                Ok(Err(OpenErr::Msg(e))) => {
                    self.pending = None;
                    self.logmsg(e.clone(), true);
                    self.status = Status::Error(e);
                    changed = true;
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(_) => {
                    self.pending = None;
                    self.status = Status::Error(tr("connexion interrompue", "connection interrupted").into());
                }
            }
        }
        if let Some(rx) = &mut self.list_rx {
            match rx.try_recv() {
                Ok(Ok((dir, v))) => {
                    self.remote_dir = dir.clone();
                    self.remote_edit = dir;
                    self.remote_entries = v;
                    let names: BTreeSet<String> = self.remote_entries.iter().map(|e| e.name.clone()).collect();
                    self.remote_sel.retain(|n| names.contains(n));
                    self.list_rx = None;
                    changed = true;
                }
                Ok(Err(e)) => {
                    self.list_rx = None;
                    self.remote_edit = self.remote_dir.clone();
                    self.logmsg(e, true);
                    changed = true;
                }
                Err(oneshot::error::TryRecvError::Empty) => {}
                Err(_) => self.list_rx = None,
            }
        }
        let mut msgs = vec![];
        self.op_rx.retain_mut(|rx| match rx.try_recv() {
            Ok(r) => {
                msgs.push(r);
                false
            }
            Err(oneshot::error::TryRecvError::Empty) => true,
            Err(_) => false,
        });
        if !msgs.is_empty() {
            for m in msgs {
                match m {
                    Ok(s) => self.logmsg(s, false),
                    Err(s) => self.logmsg(s, true),
                }
            }
            let d = self.remote_dir.clone();
            self.refresh_remote(d);
            self.refresh_local();
            changed = true;
        }
        if let Some(q) = &self.queue {
            let jobs = q.jobs();
            let done = jobs.iter().filter(|j| !matches!(j.status(), JobStatus::Queued | JobStatus::Running)).count();
            let running = jobs.iter().any(|j| j.status() == JobStatus::Running);
            if done != self.done_seen {
                self.done_seen = done;
                let d = self.remote_dir.clone();
                self.refresh_remote(d);
                self.refresh_local();
                changed = true;
            }
            changed |= running;
        }
        changed || self.pending.is_some() || self.list_rx.is_some() || !self.op_rx.is_empty()
    }

    pub fn close(&mut self) {
        if let Some(fs) = self.fs.take() {
            self.rt.spawn(async move { fs.lock().await.close().await });
        }
        if let Some(q) = &self.queue {
            for j in q.jobs() {
                q.cancel(j.id);
            }
        }
    }

    // ------------------------------------------------------------ actions ---

    pub fn upload(&mut self, names: &[String]) {
        let Some(q) = &self.queue else { return };
        for n in names {
            let local = self.local_dir.join(n);
            let is_dir = local.is_dir();
            q.push(Direction::Upload, local, files::join(&self.remote_dir, n), is_dir, self.resume);
        }
    }

    pub fn upload_paths(&mut self, paths: &[PathBuf]) {
        let Some(q) = &self.queue else { return };
        for p in paths {
            let Some(n) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else { continue };
            q.push(Direction::Upload, p.clone(), files::join(&self.remote_dir, &n), p.is_dir(), self.resume);
        }
    }

    pub fn download(&mut self, names: &[String]) {
        let Some(q) = &self.queue else { return };
        for n in names {
            let is_dir = self.remote_entries.iter().any(|e| &e.name == n && e.is_dir);
            q.push(Direction::Download, self.local_dir.join(n), files::join(&self.remote_dir, n), is_dir, self.resume);
        }
    }

    fn apply_edit(&mut self, e: Edit) {
        match e {
            Edit::Mkdir(Side::Local, name) => {
                let r = std::fs::create_dir(self.local_dir.join(&name));
                self.logmsg(r.map(|_| tf!("Dossier local {name} créé", "Local folder {name} created")).unwrap_or_else(|e| e.to_string()), false);
                self.refresh_local();
            }
            Edit::Rename(Side::Local, from, to) => {
                let r = std::fs::rename(self.local_dir.join(&from), self.local_dir.join(&to));
                if let Err(e) = r {
                    self.logmsg(e.to_string(), true);
                }
                self.refresh_local();
            }
            Edit::Delete(Side::Local, names) => {
                for n in names {
                    let p = self.local_dir.join(&n);
                    let r = if p.is_dir() { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
                    if let Err(e) = r {
                        self.logmsg(format!("{n} : {e}"), true);
                    }
                }
                self.refresh_local();
            }
            Edit::Mkdir(Side::Remote, name) => {
                let path = files::join(&self.remote_dir, &name);
                self.remote_op(move |fs| Box::pin(async move { fs.lock().await.mkdir(&path).await.map(|_| tf!("Dossier {path} créé", "Folder {path} created")).map_err(|e| e.to_string()) }));
            }
            Edit::Rename(Side::Remote, from, to) => {
                let (a, b) = (files::join(&self.remote_dir, &from), files::join(&self.remote_dir, &to));
                self.remote_op(move |fs| Box::pin(async move { fs.lock().await.rename(&a, &b).await.map(|_| tf!("{a} renommé en {b}", "{a} renamed to {b}")).map_err(|e| e.to_string()) }));
            }
            Edit::Delete(Side::Remote, names) => {
                let dir = self.remote_dir.clone();
                let entries: Vec<(String, bool)> = names.iter().map(|n| (files::join(&dir, n), self.remote_entries.iter().any(|e| &e.name == n && e.is_dir))).collect();
                self.remote_op(move |fs| {
                    Box::pin(async move {
                        let mut g = fs.lock().await;
                        for (p, is_dir) in &entries {
                            remove_remote(g.as_mut(), p, *is_dir).await.map_err(|e| format!("{p} : {e}"))?;
                        }
                        Ok(tf!("{} élément(s) supprimé(s)", "{} item(s) deleted", entries.len()))
                    })
                });
            }
        }
    }

    // ----------------------------------------------------------------- UI ---

    pub fn ui(&mut self, ui: &mut Ui) {
        if let Some(c) = self.cert_prompt.clone() {
            self.cert_modal(ui.ctx(), &c);
        }
        if let Status::Error(e) = &self.status
            && self.cert_prompt.is_none() {
                ui.colored_label(theme::err(), e);
            }
        // fichiers déposés depuis le système : envoi dans le dossier distant courant
        let dropped: Vec<PathBuf> = ui.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty()).collect());
        if !dropped.is_empty() && self.queue.is_some() {
            self.upload_paths(&dropped);
        }
        let queue_h = 170.0;
        let avail = ui.available_size();
        let panes_h = (avail.y - queue_h - 8.0).max(160.0);
        let mut action: Option<Action> = None;
        ui.allocate_ui(egui::vec2(avail.x, panes_h), |ui| {
            ui.set_min_height(panes_h);
            ui.columns(2, |cols| {
                if let Some(a) = self.pane(&mut cols[0], Side::Local) {
                    action = Some(a);
                }
                if let Some(a) = self.pane(&mut cols[1], Side::Remote) {
                    action = Some(a);
                }
            });
        });
        if let Some(a) = action {
            self.do_action(a);
        }
        ui.separator();
        self.queue_ui(ui);
        self.edit_modal(ui.ctx());
    }

    fn do_action(&mut self, a: Action) {
        match a {
            Action::Cd(Side::Local, p) => self.set_local_dir(p.into()),
            Action::Cd(Side::Remote, p) => self.refresh_remote(p),
            Action::Up(Side::Local) => {
                if let Some(p) = self.local_dir.parent().map(Path::to_path_buf) {
                    self.set_local_dir(p);
                }
            }
            Action::Up(Side::Remote) => {
                let p = files::parent(&self.remote_dir);
                self.refresh_remote(p);
            }
            Action::Refresh(Side::Local) => self.refresh_local(),
            Action::Refresh(Side::Remote) => {
                let d = self.remote_dir.clone();
                self.refresh_remote(d)
            }
            Action::Transfer(Side::Local, names) => self.upload(&names),
            Action::Transfer(Side::Remote, names) => self.download(&names),
            Action::Dropped(target, d) => {
                if d.side != target {
                    match target {
                        Side::Remote => self.upload(&d.names),
                        Side::Local => self.download(&d.names),
                    }
                }
            }
            Action::Mkdir(s) => self.edit = Some(Edit::Mkdir(s, String::new())),
            Action::Rename(s, n) => self.edit = Some(Edit::Rename(s, n.clone(), n)),
            Action::Delete(s, n) => self.edit = Some(Edit::Delete(s, n)),
        }
    }

    fn pane(&mut self, ui: &mut Ui, side: Side) -> Option<Action> {
        let mut act = None;
        let connected = side == Side::Local || self.fs.is_some();
        egui::Frame::new().fill(theme::card()).inner_margin(8.0).corner_radius(4.0).show(ui, |ui| {
            ui.set_min_size(ui.available_size());
            ui.horizontal(|ui| {
                theme::section(ui, if side == Side::Local { tr("Local", "Local") } else { tr("Distant", "Remote") });
                if side == Side::Remote
                    && let Some(fs) = &self.fs
                        && let Ok(g) = fs.try_lock() {
                            ui.label(RichText::new(g.kind()).size(12.0).color(theme::accent()));
                        }
            });
            ui.horizontal(|ui| {
                if ui.small_button("..").on_hover_text(tr("Dossier parent", "Parent folder")).clicked() {
                    act = Some(Action::Up(side));
                }
                // bouton à droite d'abord, puis le chemin occupe la place restante : largeur juste quelle que soit
                // la langue (« Actualiser » débordait du panneau distant avec une marge fixe de 70 px)
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(tr("Actualiser", "Refresh")).clicked() {
                        act = Some(Action::Refresh(side));
                    }
                    let edit = if side == Side::Local { &mut self.local_edit } else { &mut self.remote_edit };
                    let r = ui.add(egui::TextEdit::singleline(edit).desired_width(ui.available_width()).font(egui::TextStyle::Monospace));
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        act = Some(Action::Cd(side, edit.clone()));
                    }
                });
            });
            ui.horizontal(|ui| {
                let sel: Vec<String> = if side == Side::Local { self.local_sel.iter().cloned().collect() } else { self.remote_sel.iter().cloned().collect() };
                let label = if side == Side::Local { tr("Envoyer ->", "Upload ->") } else { tr("<- Recevoir", "<- Download") };
                if ui.add_enabled(connected && self.fs.is_some() && !sel.is_empty(), egui::Button::new(label)).clicked() {
                    act = Some(Action::Transfer(side, sel.clone()));
                }
                if ui.add_enabled(connected, egui::Button::new(tr("Nouveau dossier", "New folder"))).clicked() {
                    act = Some(Action::Mkdir(side));
                }
                if ui.add_enabled(sel.len() == 1, egui::Button::new(tr("Renommer", "Rename"))).clicked() {
                    act = Some(Action::Rename(side, sel[0].clone()));
                }
                if ui.add_enabled(!sel.is_empty(), egui::Button::new(tr("Supprimer", "Delete"))).clicked() {
                    act = Some(Action::Delete(side, sel.clone()));
                }
            });
            ui.separator();
            let (_, payload) = ui.dnd_drop_zone::<DragFiles, ()>(egui::Frame::new().fill(theme::card()), |ui| {
                ui.set_min_size(ui.available_size());
                egui::ScrollArea::vertical().id_salt(("pane", side as u8)).auto_shrink([false, false]).show(ui, |ui| {
                    if let Some(a) = self.rows(ui, side) {
                        act = Some(a);
                    }
                });
            });
            if let Some(p) = payload {
                act = Some(Action::Dropped(side, (*p).clone()));
            }
        });
        act
    }

    fn rows(&mut self, ui: &mut Ui, side: Side) -> Option<Action> {
        let mut act = None;
        let entries = if side == Side::Local { self.local_entries.clone() } else { self.remote_entries.clone() };
        let mods = ui.input(|i| i.modifiers);
        let name_w = (ui.available_width() - 230.0).max(120.0);
        egui::Grid::new(("grid", side as u8)).striped(true).num_columns(3).min_col_width(60.0).show(ui, |ui| {
            ui.label(RichText::new(tr("Nom", "Name")).strong());
            ui.label(RichText::new(tr("Taille", "Size")).strong());
            ui.label(RichText::new(tr("Modifié", "Modified")).strong());
            ui.end_row();
            for e in &entries {
                let sel_set = if side == Side::Local { &mut self.local_sel } else { &mut self.remote_sel };
                let selected = sel_set.contains(&e.name);
                let label = if e.is_dir { format!("[{}]", e.name) } else { e.name.clone() };
                let text = RichText::new(label).color(if e.is_dir { theme::accent() } else { theme::text() });
                let drag_names: Vec<String> = if selected { sel_set.iter().cloned().collect() } else { vec![e.name.clone()] };
                // atome extensible après le nom : nom aligné à gauche comme FileZilla (centré auparavant), libellé
                // d'accessibilité inchangé (un atome sans texte n'y ajoute rien)
                let r = ui.add_sized([name_w, 18.0], egui::Button::selectable(selected, (text, egui::Atom::grow())).wrap_mode(egui::TextWrapMode::Truncate).sense(egui::Sense::click_and_drag()));
                if r.drag_started() {
                    r.dnd_set_drag_payload(DragFiles { side, names: drag_names });
                }
                if r.clicked() {
                    if mods.ctrl || mods.command {
                        if !sel_set.remove(&e.name) {
                            sel_set.insert(e.name.clone());
                        }
                    } else {
                        sel_set.clear();
                        sel_set.insert(e.name.clone());
                    }
                }
                if r.double_clicked() {
                    act = Some(if e.is_dir {
                        match side {
                            Side::Local => Action::Cd(side, self.local_dir.join(&e.name).display().to_string()),
                            Side::Remote => Action::Cd(side, files::join(&self.remote_dir, &e.name)),
                        }
                    } else {
                        Action::Transfer(side, vec![e.name.clone()])
                    });
                }
                ui.label(RichText::new(if e.is_dir { String::new() } else { fmt_size(e.size) }).color(theme::text_dim()));
                ui.label(RichText::new(e.modified.map(fmt_time).unwrap_or_default()).color(theme::text_dim()));
                ui.end_row();
            }
        });
        act
    }

    fn queue_ui(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            theme::section(ui, tr("File de transferts", "Transfer queue"));
            ui.checkbox(&mut self.resume, tr("Reprendre les fichiers partiels", "Resume partial files"));
            if let Some(q) = &self.queue
                && ui.small_button(tr("Vider les terminés", "Clear finished")).clicked() {
                    q.clear_done();
                    self.done_seen = 0;
                }
        });
        let Some(q) = self.queue.clone() else {
            for (m, err) in self.log.iter().rev().take(4) {
                ui.label(RichText::new(m).color(if *err { theme::err() } else { theme::text_dim() }));
            }
            return;
        };
        egui::ScrollArea::vertical().id_salt("queue").max_height(150.0).auto_shrink([false, true]).show(ui, |ui| {
            for j in q.jobs().iter().rev() {
                if j.is_dir && matches!(j.status(), JobStatus::Done(_)) {
                    continue;
                }
                ui.horizontal(|ui| {
                    let arrow = if j.direction == Direction::Upload { "->" } else { "<-" };
                    let name = Path::new(&j.remote).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| j.remote.clone());
                    ui.allocate_ui_with_layout(egui::vec2(260.0, 18.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.set_min_width(260.0);
                        ui.add(egui::Label::new(format!("{arrow} {name}")).truncate());
                    });
                    let done = j.progress.done.load(Ordering::Relaxed);
                    let total = j.progress.total.load(Ordering::Relaxed);
                    let frac = if total > 0 { done as f32 / total as f32 } else { 0.0 };
                    match j.status() {
                        JobStatus::Queued => {
                            ui.label(RichText::new(tr("en attente", "queued")).color(theme::text_dim()));
                        }
                        JobStatus::Running => {
                            ui.add(egui::ProgressBar::new(frac).desired_width(220.0).text(if total > 0 { format!("{} / {}", fmt_size(done), fmt_size(total)) } else { tr("préparation…", "preparing…").to_string() }));
                            if ui.small_button(tr("Annuler", "Cancel")).clicked() {
                                q.cancel(j.id);
                            }
                        }
                        JobStatus::Done(n) => {
                            ui.label(RichText::new(tf!("terminé ({})", "done ({})", fmt_size(n))).color(theme::ok()));
                        }
                        JobStatus::Failed(e) => {
                            ui.label(RichText::new(tf!("échec : {e}", "failed: {e}")).color(theme::err()));
                            if ui.small_button(tr("Reprendre", "Resume")).clicked() {
                                q.retry(j.id);
                            }
                        }
                        JobStatus::Cancelled => {
                            ui.label(RichText::new(tr("annulé", "cancelled")).color(theme::warn()));
                            if ui.small_button(tr("Reprendre", "Resume")).clicked() {
                                q.retry(j.id);
                            }
                        }
                    }
                });
            }
            for (m, err) in self.log.iter().rev().take(3) {
                ui.label(RichText::new(m).size(12.0).color(if *err { theme::err() } else { theme::text_dim() }));
            }
        });
    }

    fn edit_modal(&mut self, ctx: &egui::Context) {
        let Some(e) = &mut self.edit else { return };
        let mut ok = false;
        let mut cancel = false;
        egui::Modal::new(egui::Id::unique(("fedit", self.id))).show(ctx, |ui| {
            ui.set_width(380.0);
            match e {
                Edit::Mkdir(_, name) => {
                    ui.heading(tr("Nouveau dossier", "New folder"));
                    let r = ui.text_edit_singleline(name);
                    r.request_focus();
                    ok |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                }
                Edit::Rename(_, from, to) => {
                    ui.heading(tr("Renommer", "Rename"));
                    ui.label(RichText::new(from.as_str()).color(theme::text_dim()));
                    let r = ui.text_edit_singleline(to);
                    r.request_focus();
                    ok |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                }
                Edit::Delete(_, names) => {
                    ui.heading(tr("Supprimer", "Delete"));
                    ui.label(tf!("{} élément(s) : {}", "{} item(s): {}", names.len(), names.join(", ")));
                    ui.colored_label(theme::warn(), tr("Les dossiers sont supprimés avec leur contenu.", "Folders are deleted with their contents."));
                }
            }
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(tr("Valider", "OK")).fill(theme::accent_dark())).clicked() {
                    ok = true;
                }
                if ui.button(tr("Annuler", "Cancel")).clicked() {
                    cancel = true;
                }
            });
        });
        if ok {
            let e = self.edit.take().unwrap();
            let valid = match &e {
                Edit::Mkdir(_, n) | Edit::Rename(_, _, n) => !n.trim().is_empty() && !n.contains('/'),
                Edit::Delete(..) => true,
            };
            if valid {
                self.apply_edit(e);
            }
        } else if cancel {
            self.edit = None;
        }
    }

    fn cert_modal(&mut self, ctx: &egui::Context, c: &CertPrompt) {
        let mut decision = None;
        egui::Modal::new(egui::Id::unique(("cert", self.id))).show(ctx, |ui| {
            ui.set_width(520.0);
            ui.heading(if c.changed { tr("Certificat TLS modifié", "TLS certificate changed") } else { tr("Certificat TLS non vérifié", "Unverified TLS certificate") });
            ui.label(tf!("{}:{} présente un certificat qui n'est signé par aucune autorité reconnue.", "{}:{} presents a certificate that is not signed by any trusted authority.", c.host, c.port));
            if c.changed {
                ui.colored_label(theme::err(), tr("Il diffère du certificat accepté précédemment : possible interception.", "It differs from the previously accepted certificate: possible interception."));
            }
            ui.monospace(&c.fingerprint);
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(tr("Faire confiance et enregistrer", "Trust and save")).fill(theme::accent_dark())).clicked() {
                    decision = Some(true);
                }
                if ui.button(tr("Refuser", "Reject")).clicked() {
                    decision = Some(false);
                }
            });
        });
        match decision {
            Some(true) => {
                self.cert_prompt = None;
                if let Err(e) = files::remember_cert(&self.known_certs, &c.host, c.port, &c.fingerprint) {
                    self.logmsg(e.to_string(), true);
                }
                self.start();
            }
            Some(false) => {
                self.cert_prompt = None;
                self.status = Status::Error(tr("certificat refusé", "certificate rejected").into());
            }
            None => {}
        }
    }
}

enum Action {
    Cd(Side, String),
    Up(Side),
    Refresh(Side),
    Transfer(Side, Vec<String>),
    Dropped(Side, DragFiles),
    Mkdir(Side),
    Rename(Side, String),
    Delete(Side, Vec<String>),
}

mod futures_like {
    pub type BoxFut = std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send>>;
}

/// Suppression récursive d'un dossier distant.
fn remove_remote<'a>(fs: &'a mut dyn RemoteFs, path: &'a str, is_dir: bool) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), FsError>> + Send + 'a>> {
    Box::pin(async move {
        if !is_dir {
            return fs.remove_file(path).await;
        }
        for e in fs.list(path).await? {
            let p = files::join(path, &e.name);
            remove_remote(fs, &p, e.is_dir && !e.is_link).await?;
        }
        fs.remove_dir(path).await
    })
}

pub fn fmt_size(n: u64) -> String {
    let u: [&str; 5] = if kconnect_i18n::is_en() { ["B", "KiB", "MiB", "GiB", "TiB"] } else { ["o", "Kio", "Mio", "Gio", "Tio"] };
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < u.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} {}", u[0]) } else { format!("{v:.1} {}", u[i]) }
}

/// Date « AAAA-MM-JJ HH:MM » à l'heure locale du poste (fuseau du système, heure d'été comprise ; `TZ` sous Linux).
/// Format à largeur fixe : l'ordre du texte suit l'ordre des dates.
pub fn fmt_time(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(t).format("%Y-%m-%d %H:%M").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn formats() {
        assert_eq!(fmt_size(512), "512 o");
        assert_eq!(fmt_size(3 * 1024 * 1024), "3.0 Mio");
        // largeur fixe quel que soit le fuseau ; l'heure locale elle-même : tests/heure_locale.rs (fuseau fixé)
        assert_eq!(fmt_time(UNIX_EPOCH + Duration::from_secs(1_765_000_000)).len(), "2025-12-06 05:46".len());
    }
}
