//! Onglet RDP : image du bureau distant (texture egui), clavier en codes de balayage,
//! souris, molette, presse-papiers texte, redimensionnement dynamique, plein écran,
//! validation du certificat au premier contact.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use egui::{Color32, ColorImage, Event, Key, Modifiers, PointerButton, Pos2, Rect, Sense, TextureHandle, TextureOptions, Vec2};
use kconnect_rdp::{RdpConfig, RdpEvent, RdpHandle, RdpInput};
use uuid::Uuid;

use kconnect_i18n::{tf, tr};

use crate::term_tab::Status;
use crate::theme;

#[derive(Debug, Clone, PartialEq)]
pub struct RdpCertPrompt {
    /// Le serveur, ou la passerelle RD.
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    pub changed: bool,
}

pub struct RdpTab {
    pub id: Uuid,
    pub conn_id: Option<Uuid>,
    pub title: String,
    pub status: Status,
    pub cfg: RdpConfig,
    pub handle: Option<RdpHandle>,
    pub cert_prompt: Option<RdpCertPrompt>,
    pub fullscreen: bool,
    pub dynamic_resize: bool,
    rt: tokio::runtime::Handle,
    texture: Option<TextureHandle>,
    version: u64,
    /// Taille actuelle du bureau distant.
    pub remote_size: (u16, u16),
    /// Dernière taille demandée et instant du dernier changement de la zone d'affichage.
    asked: Option<(u16, u16)>,
    area_changed: Option<(Instant, (u16, u16))>,
    mods: Modifiers,
    pub has_focus: bool,
    want_focus: bool,
    /// Texte reçu du serveur, à placer dans le presse-papiers local.
    clip_in: Option<String>,
    /// Zone de l'image affichée (points), pour convertir la position de la souris.
    shown: Option<Rect>,
    pub frames: u64,
}

impl RdpTab {
    pub fn new(title: &str, conn_id: Option<Uuid>, rt: tokio::runtime::Handle, cfg: RdpConfig, fullscreen: bool, dynamic_resize: bool) -> Self {
        let mut t = Self {
            id: Uuid::new_v4(),
            conn_id,
            title: title.into(),
            status: Status::Connecting,
            remote_size: (cfg.width, cfg.height),
            cfg,
            handle: None,
            cert_prompt: None,
            fullscreen,
            dynamic_resize,
            rt,
            texture: None,
            version: 0,
            asked: None,
            area_changed: None,
            mods: Modifiers::NONE,
            has_focus: false,
            want_focus: true,
            clip_in: None,
            shown: None,
            frames: 0,
        };
        t.start();
        t
    }

    pub fn known_certs(&self) -> PathBuf {
        self.cfg.known_certs.clone()
    }

    pub fn start(&mut self) {
        self.status = Status::Connecting;
        let _g = self.rt.enter();
        self.handle = Some(kconnect_rdp::spawn(self.cfg.clone()));
    }

    fn send(&self, i: RdpInput) {
        if let Some(h) = &self.handle {
            let _ = h.input.send(i);
        }
    }

    pub fn close(&mut self) {
        self.send(RdpInput::Close);
        self.handle = None;
    }

    /// Traite les événements de la session ; `true` si l'affichage doit être rafraîchi.
    pub fn poll(&mut self) -> bool {
        let Some(h) = &mut self.handle else { return false };
        let mut any = false;
        let mut ended = false;
        while let Ok(e) = h.events.try_recv() {
            any = true;
            match e {
                RdpEvent::Connected { width, height } | RdpEvent::Resized { width, height } => {
                    self.status = Status::Connected;
                    self.remote_size = (width, height);
                }
                RdpEvent::Frame => self.frames += 1,
                RdpEvent::ClipboardText(t) => self.clip_in = Some(t),
                RdpEvent::CertUnknown { host, port, fingerprint, changed } => {
                    self.cert_prompt = Some(RdpCertPrompt { host, port, fingerprint, changed });
                    self.status = Status::Error(tr("certificat à valider", "certificate to be validated").into());
                    ended = true;
                }
                RdpEvent::Error(m) => {
                    self.status = Status::Error(m);
                    ended = true;
                }
                RdpEvent::Closed(m) => {
                    self.status = Status::Closed(m);
                    ended = true;
                }
            }
        }
        if ended {
            self.handle = None;
        }
        any || self.status == Status::Connected
    }

    /// Contenu actuel de l'image distante (largeur, hauteur, version).
    pub fn framebuffer_info(&self) -> Option<(u16, u16, u64)> {
        let h = self.handle.as_ref()?;
        let f = h.fb.lock().ok()?;
        Some((f.width, f.height, f.version))
    }

    /// Zone où l'image distante est affichée (points), si elle l'a été.
    pub fn shown_rect(&self) -> Option<Rect> {
        self.shown
    }

    pub fn pixel(&self, x: usize, y: usize) -> Option<[u8; 4]> {
        let h = self.handle.as_ref()?;
        let f = h.fb.lock().ok()?;
        let i = (y * f.width as usize + x) * 4;
        f.data.get(i..i + 4).map(|p| [p[0], p[1], p[2], p[3]])
    }

    fn update_texture(&mut self, ctx: &egui::Context) {
        let Some(h) = &self.handle else { return };
        let (img, size) = {
            let f = h.fb.lock().unwrap();
            if f.version == self.version || f.width == 0 {
                return;
            }
            self.version = f.version;
            let pixels: Vec<Color32> = f.data.as_chunks::<4>().0.iter().map(|p| Color32::from_rgb(p[0], p[1], p[2])).collect();
            (ColorImage::new([f.width as usize, f.height as usize], pixels), (f.width, f.height))
        };
        // taille de référence = celle de l'image réellement affichée (un `ResetGraphics` EGFX peut
        // la changer sans autre annonce) : affichage et conversion de la souris restent d'accord
        self.remote_size = size;
        match &mut self.texture {
            Some(t) => t.set(img, TextureOptions::LINEAR),
            None => self.texture = Some(ctx.load_texture(format!("rdp-{}", self.id), img, TextureOptions::LINEAR)),
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        if let Some(t) = self.clip_in.take() {
            ctx.copy_text(t);
        }
        if let Some(c) = self.cert_prompt.clone() {
            self.cert_modal(&ctx, &c);
        }
        if !self.fullscreen {
            ui.horizontal(|ui| {
                let (w, h) = self.remote_size;
                ui.label(egui::RichText::new(format!("{}:{}  {}x{}", self.cfg.host, self.cfg.port, w, h)).color(theme::text_dim()));
                if ui.small_button(tr("Plein écran", "Full screen")).on_hover_text(tr("Ctrl+Alt+Entrée pour revenir", "Ctrl+Alt+Enter to return")).clicked() {
                    self.fullscreen = true;
                }
                ui.checkbox(&mut self.dynamic_resize, tr("Ajuster a la fenetre", "Fit to window"));
                if ui.small_button(tr("Ctrl+Alt+Suppr", "Ctrl+Alt+Del")).clicked() {
                    for (sc, p) in [(0x1D, true), (0x38, true), (0xE053, true), (0xE053, false), (0x38, false), (0x1D, false)] {
                        self.send(RdpInput::Key { scancode: sc, pressed: p });
                    }
                }
            });
        }
        match &self.status {
            Status::Error(e) if self.cert_prompt.is_none() => {
                ui.colored_label(theme::err(), e);
            }
            Status::Closed(m) => {
                ui.colored_label(theme::text_dim(), m);
            }
            Status::Connecting => {
                ui.label(tr("Connexion RDP en cours...", "Connecting (RDP)..."));
            }
            _ => {}
        }
        if self.status != Status::Connected {
            return;
        }
        self.update_texture(&ctx);
        let area = ui.available_rect_before_wrap();
        let resp = ui.interact(area, ui.scope_id().with(("rdp", self.id)), Sense::click_and_drag());
        if resp.clicked() || resp.drag_started() || self.want_focus {
            resp.request_focus();
            self.want_focus = false;
        }
        let focused = resp.has_focus();
        if self.has_focus && !focused {
            self.send(RdpInput::ReleaseAll);
            self.mods = Modifiers::NONE;
        }
        self.has_focus = focused;
        if focused {
            ui.memory_mut(|m| m.set_focus_lock_filter(resp.id, egui::EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: true }));
        }

        // redimensionnement dynamique : taille de la zone en pixels physiques, stable 400 ms
        let ppp = ctx.pixels_per_point();
        let want = (((area.width() * ppp) as u16) & !1, (area.height() * ppp) as u16);
        if self.dynamic_resize && want.0 >= 200 && want.1 >= 200 && want != self.remote_size && Some(want) != self.asked {
            match self.area_changed {
                Some((t, s)) if s == want && t.elapsed() >= Duration::from_millis(400) => {
                    self.send(RdpInput::Resize { width: want.0, height: want.1 });
                    self.asked = Some(want);
                    self.area_changed = None;
                }
                Some((_, s)) if s == want => ctx.request_repaint_after(Duration::from_millis(100)),
                _ => {
                    self.area_changed = Some((Instant::now(), want));
                    ctx.request_repaint_after(Duration::from_millis(450));
                }
            }
        }

        let shown = image_rect(area, self.remote_size, ppp);
        ui.painter().rect_filled(area, 0.0, Color32::BLACK);
        if let Some(t) = &self.texture {
            ui.painter().image(t.id(), shown, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::WHITE);
        }
        self.shown = Some(shown);

        if focused || resp.hovered() {
            self.input_events(ui, shown, focused);
        }
        if self.fullscreen {
            egui::Area::new(egui::Id::unique(("rdp-fs", self.id))).anchor(egui::Align2::CENTER_TOP, [0.0, 2.0]).show(&ctx, |ui| {
                if ui.small_button(tr("Quitter le plein écran", "Exit full screen")).clicked() {
                    self.fullscreen = false;
                }
            });
        }
    }

    fn to_remote(&self, shown: Rect, p: Pos2) -> (u16, u16) {
        to_remote(shown, self.remote_size, p)
    }

    fn input_events(&mut self, ui: &mut egui::Ui, shown: Rect, focused: bool) {
        let events = ui.input(|i| i.events.clone());
        let mods_now = ui.input(|i| i.modifiers);
        if focused {
            // modificateurs : différences d'état -> codes de balayage
            for (was, is, sc) in [(self.mods.ctrl, mods_now.ctrl, 0x1D), (self.mods.shift, mods_now.shift, 0x2A), (self.mods.alt, mods_now.alt, 0x38)] {
                if was != is {
                    self.send(RdpInput::Key { scancode: sc, pressed: is });
                }
            }
            self.mods = mods_now;
        }
        for e in events {
            match e {
                Event::PointerMoved(p) if shown.contains(p) => {
                    let (x, y) = self.to_remote(shown, p);
                    self.send(RdpInput::MouseMove { x, y });
                }
                Event::PointerButton { pos, button, pressed, .. } if shown.contains(pos) || !pressed => {
                    let (x, y) = self.to_remote(shown, pos);
                    self.send(RdpInput::MouseMove { x, y });
                    let b = match button {
                        PointerButton::Primary => 0,
                        PointerButton::Secondary => 1,
                        PointerButton::Middle => 2,
                        _ => continue,
                    };
                    self.send(RdpInput::MouseButton { button: b, pressed });
                }
                Event::MouseWheel { delta, .. } => {
                    if delta.y != 0.0 {
                        self.send(RdpInput::Wheel { vertical: true, units: if delta.y > 0.0 { 120 } else { -120 } });
                    }
                    if delta.x != 0.0 {
                        self.send(RdpInput::Wheel { vertical: false, units: if delta.x > 0.0 { -120 } else { 120 } });
                    }
                }
                _ if !focused => {}
                Event::Key { key, physical_key, pressed, modifiers, .. } => {
                    let k = physical_key.unwrap_or(key);
                    if pressed && k == Key::Enter && modifiers.ctrl && modifiers.alt {
                        self.fullscreen = !self.fullscreen;
                        continue;
                    }
                    if let Some(sc) = scancode(k) {
                        self.send(RdpInput::Key { scancode: sc, pressed });
                    }
                }
                // Ctrl+C / Ctrl+X / Ctrl+V : egui ne transmet que l'événement presse-papiers
                Event::Copy => self.send(RdpInput::Key { scancode: 0x2E, pressed: true }),
                Event::Cut => self.send(RdpInput::Key { scancode: 0x2D, pressed: true }),
                Event::Paste(text) => {
                    self.send(RdpInput::Clipboard(text));
                    self.send(RdpInput::Key { scancode: 0x2F, pressed: true });
                }
                _ => {}
            }
        }
    }

    fn cert_modal(&mut self, ctx: &egui::Context, c: &RdpCertPrompt) {
        let mut decision = None;
        egui::Modal::new(egui::Id::unique(("rdp-cert", self.id))).show(ctx, |ui| {
            ui.set_width(520.0);
            ui.heading(if c.changed { tr("Certificat RDP modifie", "RDP certificate changed") } else { tr("Certificat RDP non vérifié", "Unverified RDP certificate") });
            let role = if self.cfg.gateway.as_ref().is_some_and(|g| g.host == c.host && g.port == c.port) { tr("La passerelle RD", "The RD Gateway") } else { tr("Le serveur", "The server") };
            ui.label(tf!("{role} {}:{} presente un certificat qui n'est signe par aucune autorite reconnue.", "{role} {}:{} presents a certificate that is not signed by any trusted authority.", c.host, c.port));
            if c.changed {
                ui.colored_label(theme::err(), tr("Il differe du certificat accepte precedemment : possible interception.", "It differs from the previously accepted certificate: possible interception."));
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
                match kconnect_net::files::remember_cert(&self.cfg.known_certs, &c.host, c.port, &c.fingerprint) {
                    Ok(()) => self.start(),
                    Err(e) => self.status = Status::Error(e.to_string()),
                }
            }
            Some(false) => {
                self.cert_prompt = None;
                self.status = Status::Error(tr("certificat refuse", "certificate rejected").into());
            }
            None => {}
        }
    }
}

/// Zone (points) où dessiner le bureau distant de `remote` pixels dans `area` : 1:1 en pixels
/// physiques si possible, sinon réduite en gardant les proportions ; centrée horizontalement.
pub fn image_rect(area: Rect, remote: (u16, u16), ppp: f32) -> Rect {
    let (rw, rh) = (remote.0.max(1) as f32 / ppp, remote.1.max(1) as f32 / ppp);
    let scale = (area.width() / rw).min(area.height() / rh).min(1.0);
    let size = Vec2::new(rw * scale, rh * scale);
    Rect::from_min_size(area.min + (area.size() - size) * 0.5 * Vec2::new(1.0, 0.0), size)
}

/// Position egui (points) -> pixel du bureau distant de `remote` pixels affiché dans `shown`.
pub fn to_remote(shown: Rect, remote: (u16, u16), p: Pos2) -> (u16, u16) {
    let (w, h) = (remote.0.max(1) as f32, remote.1.max(1) as f32);
    let x = ((p.x - shown.min.x) / shown.width() * w).clamp(0.0, w - 1.0);
    let y = ((p.y - shown.min.y) / shown.height() * h).clamp(0.0, h - 1.0);
    (x as u16, y as u16)
}

/// Touche egui (position physique) -> code de balayage PC « set 1 » (0xE0xx = étendu).
pub fn scancode(k: Key) -> Option<u16> {
    use Key::*;
    Some(match k {
        Escape => 0x01,
        Num1 => 0x02,
        Num2 => 0x03,
        Num3 => 0x04,
        Num4 => 0x05,
        Num5 => 0x06,
        Num6 => 0x07,
        Num7 => 0x08,
        Num8 => 0x09,
        Num9 => 0x0A,
        Num0 => 0x0B,
        Minus => 0x0C,
        Equals => 0x0D,
        Backspace => 0x0E,
        Tab => 0x0F,
        Q => 0x10,
        W => 0x11,
        E => 0x12,
        R => 0x13,
        T => 0x14,
        Y => 0x15,
        U => 0x16,
        I => 0x17,
        O => 0x18,
        P => 0x19,
        OpenBracket => 0x1A,
        CloseBracket => 0x1B,
        Enter => 0x1C,
        A => 0x1E,
        S => 0x1F,
        D => 0x20,
        F => 0x21,
        G => 0x22,
        H => 0x23,
        J => 0x24,
        K => 0x25,
        L => 0x26,
        Semicolon => 0x27,
        Quote => 0x28,
        Backtick => 0x29,
        Backslash => 0x2B,
        Z => 0x2C,
        X => 0x2D,
        C => 0x2E,
        V => 0x2F,
        B => 0x30,
        N => 0x31,
        M => 0x32,
        Comma => 0x33,
        Period => 0x34,
        Slash => 0x35,
        Space => 0x39,
        CapsLock => 0x3A,
        F1 => 0x3B,
        F2 => 0x3C,
        F3 => 0x3D,
        F4 => 0x3E,
        F5 => 0x3F,
        F6 => 0x40,
        F7 => 0x41,
        F8 => 0x42,
        F9 => 0x43,
        F10 => 0x44,
        NumLock => 0x45,
        ScrollLock => 0x46,
        IntlBackslash => 0x56,
        F11 => 0x57,
        F12 => 0x58,
        ArrowUp => 0xE048,
        ArrowLeft => 0xE04B,
        ArrowRight => 0xE04D,
        ArrowDown => 0xE050,
        Home => 0xE047,
        End => 0xE04F,
        PageUp => 0xE049,
        PageDown => 0xE051,
        Insert => 0xE052,
        Delete => 0xE053,
        SuperLeft => 0xE05B,
        SuperRight => 0xE05C,
        Menu => 0xE05D,
        PrintScreen => 0xE037,
        // modificateurs (gauche comme droite) : envoyés d'après l'état `Modifiers`,
        // Ctrl+Alt tient lieu d'AltGr comme sous Windows
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_de_balayage() {
        assert_eq!(scancode(Key::A), Some(0x1E));
        assert_eq!(scancode(Key::Enter), Some(0x1C));
        assert_eq!(scancode(Key::Delete), Some(0xE053));
        assert_eq!(scancode(Key::F12), Some(0x58));
        assert_eq!(scancode(Key::ControlLeft), None);
        // aucun code en double
        let all = [
            Key::Escape, Key::Num1, Key::Num0, Key::Minus, Key::Equals, Key::Backspace, Key::Tab, Key::Q, Key::P, Key::Enter, Key::A, Key::L,
            Key::Z, Key::M, Key::Space, Key::F1, Key::F10, Key::F11, Key::F12, Key::ArrowUp, Key::ArrowDown, Key::Home, Key::End, Key::Insert,
            Key::Delete, Key::PageUp, Key::PageDown,
        ];
        let mut codes: Vec<u16> = all.iter().filter_map(|k| scancode(*k)).collect();
        let n = codes.len();
        codes.sort();
        codes.dedup();
        assert_eq!(codes.len(), n);
    }

    /// Point (points egui) où le pixel distant `px` est dessiné.
    fn shown_at(shown: Rect, remote: (u16, u16), px: (u16, u16)) -> Pos2 {
        Pos2::new(
            shown.min.x + (px.0 as f32 + 0.5) / remote.0 as f32 * shown.width(),
            shown.min.y + (px.1 as f32 + 0.5) / remote.1 as f32 * shown.height(),
        )
    }

    #[test]
    fn souris_tombe_sur_le_pixel_dessine() {
        // zone décalée (barres d'onglets/outils), échelles 100/125/150/200 %, bureau 1:1, réduit
        // (letterbox), plus large ou plus haut que la zone
        for ppp in [1.0, 1.25, 1.5, 2.0] {
            for area in [Rect::from_min_size(Pos2::new(0.0, 0.0), Vec2::new(1280.0, 800.0)), Rect::from_min_size(Pos2::new(37.0, 61.5), Vec2::new(1503.0, 777.0))] {
                for remote in [(1280, 800), (2560, 1400), (3840, 2160), (800, 600), (1000, 1600)] {
                    let shown = image_rect(area, remote, ppp);
                    assert!(area.expand(0.01).contains_rect(shown), "{shown:?} hors de {area:?}");
                    let rs = (shown.width() / shown.height()) / (remote.0 as f32 / remote.1 as f32);
                    assert!((rs - 1.0).abs() < 1e-3, "proportions faussées : {rs}");
                    for px in [(0, 0), (remote.0 - 1, remote.1 - 1), (remote.0 / 2, remote.1 / 3), (remote.0 / 7, remote.1 - 2)] {
                        let got = to_remote(shown, remote, shown_at(shown, remote, px));
                        assert_eq!(got, px, "ppp {ppp}, zone {area:?}, bureau {remote:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn un_pour_un_en_pixels_physiques() {
        // 150 % : un bureau de 1920x1080 pixels tient dans 1280x720 points, sans réduction
        let area = Rect::from_min_size(Pos2::new(10.0, 40.0), Vec2::new(1400.0, 900.0));
        let shown = image_rect(area, (1920, 1080), 1.5);
        assert_eq!(shown.size(), Vec2::new(1280.0, 720.0));
        assert_eq!(shown.min, Pos2::new(10.0 + 60.0, 40.0));
    }

    #[test]
    fn taille_perimee_decale_la_souris() {
        // la cause du décalage de 0.2.1 : image retaillée par EGFX (2560x1400), conversion faite
        // avec l'ancienne taille (1280x800) ; la même zone convertie avec la vraie taille est juste
        let area = Rect::from_min_size(Pos2::new(0.0, 30.0), Vec2::new(1707.0, 933.0));
        let real = (2560, 1400);
        let shown = image_rect(area, real, 1.5);
        let target = (2000, 1200);
        let p = shown_at(shown, real, target);
        assert_eq!(to_remote(shown, real, p), target);
        let stale = to_remote(shown, (1280, 800), p);
        assert!(stale.0 < 1280 && (target.0 - stale.0) > 900, "ancienne taille : {stale:?}");
    }
}
