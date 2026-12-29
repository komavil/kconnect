//! Onglet Web : page affichée par le moteur web du système (aide `kconnect-webview`, wry :
//! WebView2 / WebKitGTK 4.1), posée comme fenêtre enfant sur la zone de l'onglet. Barre
//! d'adresse, précédent / suivant / recharger ; souris et clavier vont directement au moteur.
//! Moteur absent : message et commande d'installation, le reste de kconnect fonctionne.

use egui::{Key, Rect, Sense};
use kconnect_web::{OpenOptions, WebCmd, WebEvent, WebHandle};
use uuid::Uuid;

use kconnect_i18n::tr;

use crate::term_tab::Status;
use crate::theme;

pub struct WebTab {
    pub id: Uuid,
    pub conn_id: Option<Uuid>,
    pub title: String,
    pub page_title: String,
    pub status: Status,
    pub address: String,
    pub loading: bool,
    /// Moteur annoncé par l'aide (« WebKitGTK 2.50.1 », « WebView2 143… »).
    pub engine: String,
    /// Vue posée dans la fenêtre de kconnect (sinon fenêtre séparée).
    pub embedded: bool,
    handle: Option<WebHandle>,
    url: String,
    data_dir: Option<std::path::PathBuf>,
    bounds: Option<(i32, i32, u32, u32)>,
    visible: bool,
    /// Dessiné pendant l'image en cours (sinon la vue native est masquée).
    drawn: bool,
}

/// URL d'une connexion « Web » : l'hôte s'il contient déjà un schéma, sinon https://hôte[:port].
pub fn connection_url(host: &str, port: u16) -> String {
    let h = host.trim();
    if h.contains("://") {
        return h.to_string();
    }
    let scheme = if port == 80 || port == 8080 { "http" } else { "https" };
    if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) { format!("{scheme}://{h}/") } else { format!("{scheme}://{h}:{port}/") }
}

impl WebTab {
    /// L'aide est lancée au premier affichage, quand le rectangle de l'onglet est connu.
    pub fn new(title: &str, conn_id: Option<Uuid>, url: &str, data_dir: Option<std::path::PathBuf>) -> Self {
        Self {
            id: Uuid::new_v4(),
            conn_id,
            title: title.into(),
            page_title: String::new(),
            status: Status::Connecting,
            address: url.into(),
            loading: true,
            engine: String::new(),
            embedded: false,
            handle: None,
            url: url.into(),
            data_dir,
            bounds: None,
            visible: true,
            drawn: false,
        }
    }

    fn send(&mut self, c: WebCmd) {
        if let Some(h) = &mut self.handle {
            h.send(c);
        }
    }

    pub fn poll(&mut self) -> bool {
        let mut any = false;
        let Some(h) = &self.handle else { return self.status == Status::Connecting };
        while let Ok(e) = h.events.try_recv() {
            any = true;
            match e {
                WebEvent::Ready { engine, embedded } => {
                    self.engine = engine;
                    self.embedded = embedded;
                    self.status = Status::Connected;
                }
                WebEvent::Title(t) => self.page_title = t,
                WebEvent::Url(u) => self.address = u,
                WebEvent::Loading(l) => self.loading = l,
                WebEvent::Error(m) => {
                    self.loading = false;
                    self.status = Status::Error(m);
                }
            }
        }
        any || self.loading
    }

    /// Fin d'image : vue native masquée si l'onglet n'a pas été dessiné (autre onglet, autre vue,
    /// coffre verrouillé), réaffichée sinon.
    pub fn end_frame(&mut self) {
        let want = self.drawn;
        self.drawn = false;
        if want != self.visible {
            self.visible = want;
            self.send(WebCmd::Visible { visible: want });
        }
    }

    pub fn hide_this_frame(&mut self) {
        self.drawn = false;
    }

    pub fn close(&mut self) {
        self.handle = None; // ferme l'aide (Drop)
        self.status = Status::Closed(tr("fermé", "closed").into());
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        self.drawn = true;
        ui.horizontal(|ui| {
            if ui.button("<").on_hover_text(tr("Précédent", "Back")).clicked() {
                self.send(WebCmd::Back);
            }
            if ui.button(">").on_hover_text(tr("Suivant", "Forward")).clicked() {
                self.send(WebCmd::Forward);
            }
            if ui.button(tr("Recharger", "Reload")).clicked() {
                self.send(WebCmd::Reload);
            }
            let r = ui.add(egui::TextEdit::singleline(&mut self.address).desired_width(ui.available_width() - 90.0).id_salt(("web-addr", self.id)));
            if (r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter))) | ui.button(tr("Aller", "Go")).clicked() {
                match kconnect_web::normalize_url(&self.address) {
                    Ok(u) => {
                        self.loading = true;
                        self.send(WebCmd::Load { url: u.to_string() });
                    }
                    Err(e) => self.status = Status::Error(e),
                }
            }
        });
        match &self.status {
            Status::Error(m) => {
                ui.colored_label(theme::err(), m);
            }
            _ if self.loading => {
                ui.label(egui::RichText::new(tr("chargement…", "loading…")).size(12.0).color(theme::text_dim()));
            }
            _ => {}
        }
        let avail = ui.available_size();
        let (rect, _) = ui.allocate_exact_size(avail, Sense::hover());
        ui.painter().rect_filled(rect, 0.0, theme::card());
        if !self.embedded && self.status == Status::Connected {
            ui.painter().text(rect.center(), egui::Align2::CENTER_CENTER, tr("page ouverte dans une fenêtre séparée", "page opened in a separate window"), egui::FontId::proportional(13.0), theme::text_dim());
        }
        let ppp = ui.ctx().pixels_per_point();
        let b = px(rect, ppp);
        if self.handle.is_none() && matches!(self.status, Status::Connecting) {
            self.handle = Some(WebHandle::open(OpenOptions { url: &self.url, parent: kconnect_web::parent(), bounds: b, data_dir: self.data_dir.clone() }));
            self.bounds = Some(b);
        } else if self.bounds != Some(b) {
            self.bounds = Some(b);
            self.send(WebCmd::Bounds { x: b.0, y: b.1, w: b.2, h: b.3 });
        }
    }
}

/// Rectangle egui (points) -> pixels physiques de la zone client.
fn px(r: Rect, ppp: f32) -> (i32, i32, u32, u32) {
    ((r.min.x * ppp).round() as i32, (r.min.y * ppp).round() as i32, ((r.width() * ppp).round() as u32).max(1), ((r.height() * ppp).round() as u32).max(1))
}
