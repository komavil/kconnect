//! Onglet terminal : rendu de l'écran `kconnect-term`, clavier, souris, copier/coller.

use std::sync::Arc;

use egui::{Color32, FontFamily, FontId, Pos2, Rect, Sense, Stroke, Vec2};
use kconnect_net::forward::ActiveForward;
use kconnect_net::ssh::{ShellEvent, ShellInput, SshSession};
use kconnect_term::{Key, Mods, Terminal};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use uuid::Uuid;

use kconnect_i18n::{tf, tr};

use crate::theme;

#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    Connecting,
    Connected,
    Closed(String),
    Error(String),
}

pub struct Connected {
    pub input: UnboundedSender<ShellInput>,
    pub output: UnboundedReceiver<ShellEvent>,
    pub session: Option<Arc<SshSession>>,
    pub forwards: Vec<ActiveForward>,
    pub notes: Vec<String>,
}

pub struct TermTab {
    pub id: Uuid,
    pub conn_id: Option<Uuid>,
    pub title: String,
    pub term: Terminal,
    pub status: Status,
    pub io: Option<Connected>,
    pub pending: Option<tokio::sync::oneshot::Receiver<Result<Connected, String>>>,
    sel_start: Option<(usize, usize)>,
    sel_end: Option<(usize, usize)>,
    pub font_size: f32,
    pub has_focus: bool,
    pub want_focus: bool,
}

impl TermTab {
    pub fn new(title: &str, conn_id: Option<Uuid>, scrollback: usize, font_size: f32) -> Self {
        Self {
            id: Uuid::new_v4(),
            conn_id,
            title: title.into(),
            term: Terminal::new(80, 24, scrollback),
            status: Status::Connecting,
            io: None,
            pending: None,
            sel_start: None,
            sel_end: None,
            font_size,
            has_focus: true,
            want_focus: true,
        }
    }

    pub fn session(&self) -> Option<Arc<SshSession>> {
        self.io.as_ref().and_then(|c| c.session.clone())
    }

    fn send(&self, data: Vec<u8>) {
        if let Some(io) = &self.io {
            let _ = io.input.send(ShellInput::Data(data));
        }
    }

    /// Pompe les événements réseau ; renvoie `true` si l'écran a changé.
    pub fn poll(&mut self) -> bool {
        let mut changed = false;
        if let Some(rx) = &mut self.pending {
            match rx.try_recv() {
                Ok(Ok(c)) => {
                    for n in &c.notes {
                        self.term.feed(format!("\x1b[36m{n}\x1b[0m\r\n").as_bytes());
                    }
                    let (cols, rows) = self.term.size();
                    let _ = c.input.send(ShellInput::Resize { cols: cols as u32, rows: rows as u32 });
                    self.io = Some(c);
                    self.status = Status::Connected;
                    self.want_focus = true;
                    self.pending = None;
                    changed = true;
                }
                Ok(Err(e)) => {
                    self.term.feed(format!("\r\n\x1b[31m{e}\x1b[0m\r\n").as_bytes());
                    self.status = Status::Error(e);
                    self.pending = None;
                    changed = true;
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
                Err(_) => {
                    self.status = Status::Error(tr("tâche de connexion interrompue", "connection task interrupted").into());
                    self.pending = None;
                }
            }
        }
        let mut closed = None;
        if let Some(io) = &mut self.io {
            while let Ok(ev) = io.output.try_recv() {
                match ev {
                    ShellEvent::Data(d) => {
                        self.term.feed(&d);
                        changed = true;
                    }
                    ShellEvent::Exit(code) => closed = Some(tf!("session terminée (code {code})", "session ended (code {code})")),
                    ShellEvent::Closed => {
                        closed.get_or_insert_with(|| tr("connexion fermée", "connection closed").to_string());
                    }
                }
            }
            let resp = self.term.take_responses();
            if !resp.is_empty() {
                let _ = io.input.send(ShellInput::Data(resp));
            }
        }
        if let Some(msg) = closed
            && self.status == Status::Connected {
                self.term.feed(format!("\r\n\x1b[33m[{msg}]\x1b[0m\r\n").as_bytes());
                self.status = Status::Closed(msg);
                changed = true;
            }
        changed
    }

    pub fn close(&mut self) {
        if let Some(io) = &self.io {
            let _ = io.input.send(ShellInput::Close);
        }
        if let Some(io) = &mut self.io {
            for f in &mut io.forwards {
                f.stop();
            }
        }
    }

    fn cell_size(&self, ui: &egui::Ui) -> Vec2 {
        let font = FontId::new(self.font_size, FontFamily::Monospace);
        let w = ui.fonts_mut(|f| f.glyph_width(&font, 'M'));
        let h = ui.fonts_mut(|f| f.row_height(&font));
        Vec2::new(w.max(1.0), h.ceil().max(1.0))
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) {
        // palette du thème actif (bascule clair / sombre en direct, y compris en mode Auto)
        if self.term.palette.bg != theme::term_palette().bg {
            self.term.palette = theme::term_palette();
        }
        let cell = self.cell_size(ui);
        let avail = ui.available_size();
        let cols = ((avail.x - 8.0) / cell.x).floor().max(10.0) as usize;
        let rows = ((avail.y - 8.0) / cell.y).floor().max(3.0) as usize;
        if (cols, rows) != self.term.size() {
            self.term.resize(cols, rows);
            if let Some(io) = &self.io {
                let _ = io.input.send(ShellInput::Resize { cols: cols as u32, rows: rows as u32 });
            }
        }
        let (resp, painter) = ui.allocate_painter(avail, Sense::click_and_drag());
        let origin = resp.rect.min + Vec2::new(4.0, 4.0);
        painter.rect_filled(resp.rect, 0.0, theme::term_bg());
        if resp.clicked() || resp.drag_started() || std::mem::take(&mut self.want_focus) {
            resp.request_focus();
        }
        let id = resp.id;
        let focused = ui.memory(|m| m.has_focus(id));
        self.has_focus = focused;
        if focused {
            ui.memory_mut(|m| m.set_focus_lock_filter(id, egui::EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: true }));
        }

        let screen = self.term.screen();
        let to_cell = |p: Pos2| -> (usize, usize) {
            let c = ((p.x - origin.x) / cell.x).floor().clamp(0.0, (screen.cols - 1) as f32) as usize;
            let r = ((p.y - origin.y) / cell.y).floor().clamp(0.0, (screen.rows - 1) as f32) as usize;
            (r, c)
        };
        // sélection à la souris
        if resp.drag_started() {
            if let Some(p) = resp.interact_pointer_pos() {
                self.sel_start = Some(to_cell(p));
                self.sel_end = self.sel_start;
            }
        } else if resp.dragged() {
            if let Some(p) = resp.interact_pointer_pos() {
                self.sel_end = Some(to_cell(p));
            }
        } else if resp.clicked() {
            self.sel_start = None;
            self.sel_end = None;
        }
        if resp.drag_stopped()
            && let (Some(a), Some(b)) = (self.sel_start, self.sel_end) {
                let t = screen.selection_text(a, b);
                if !t.is_empty() {
                    ui.ctx().copy_text(t);
                }
            }
        // clic milieu / droit : coller (comme PuTTY)
        if resp.middle_clicked() || resp.secondary_clicked() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }

        // rendu des cellules
        let font = FontId::new(self.font_size, FontFamily::Monospace);
        let sel = match (self.sel_start, self.sel_end) {
            (Some(a), Some(b)) if a != b => Some(if a <= b { (a, b) } else { (b, a) }),
            _ => None,
        };
        let term_bg = Color32::from_rgb(self.term.palette.bg[0], self.term.palette.bg[1], self.term.palette.bg[2]);
        for (r, row) in screen.cells.iter().enumerate() {
            let y = origin.y + r as f32 * cell.y;
            let mut c = 0;
            while c < row.len() {
                let cv = row[c];
                let selected = sel.is_some_and(|(s, e)| (r, c) >= s && (r, c) <= e);
                let mut bg = Color32::from_rgb(cv.bg[0], cv.bg[1], cv.bg[2]);
                let mut fg = Color32::from_rgb(cv.fg[0], cv.fg[1], cv.fg[2]);
                if selected {
                    bg = theme::selected();
                    fg = theme::text();
                }
                let w = if cv.wide { 2.0 } else { 1.0 };
                let x = origin.x + c as f32 * cell.x;
                let rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(cell.x * w, cell.y));
                if bg != term_bg {
                    painter.rect_filled(rect, 0.0, bg);
                }
                if !cv.spacer && cv.ch != ' ' {
                    painter.text(Pos2::new(x, y), egui::Align2::LEFT_TOP, cv.ch, font.clone(), fg);
                    if cv.bold {
                        painter.text(Pos2::new(x + 0.6, y), egui::Align2::LEFT_TOP, cv.ch, font.clone(), fg);
                    }
                }
                if cv.underline {
                    painter.line_segment([Pos2::new(x, y + cell.y - 1.0), Pos2::new(x + cell.x * w, y + cell.y - 1.0)], Stroke::new(1.0, fg));
                }
                if cv.strike {
                    painter.line_segment([Pos2::new(x, y + cell.y / 2.0), Pos2::new(x + cell.x * w, y + cell.y / 2.0)], Stroke::new(1.0, fg));
                }
                c += 1;
            }
        }
        if let Some((r, c)) = screen.cursor {
            let rect = Rect::from_min_size(Pos2::new(origin.x + c as f32 * cell.x, origin.y + r as f32 * cell.y), cell);
            if focused {
                painter.rect_filled(rect, 0.0, theme::accent().gamma_multiply(0.7));
                let ch = screen.cells[r][c].ch;
                if ch != ' ' {
                    painter.text(rect.min, egui::Align2::LEFT_TOP, ch, font.clone(), theme::term_bg());
                }
            } else {
                painter.rect_stroke(rect, 0.0, Stroke::new(1.0, theme::accent()), egui::StrokeKind::Inside);
            }
        }

        // molette : historique
        if resp.hovered() {
            let dy = ui.input(|i| i.smooth_scroll_delta.y);
            if dy.abs() > 0.5 {
                self.term.scroll((dy / cell.y).round() as i32);
            }
        }

        if focused {
            self.handle_keys(ui);
        }
    }

    fn handle_keys(&mut self, ui: &mut egui::Ui) {
        let events = ui.input(|i| i.events.clone());
        let app_cursor = self.term.app_cursor();
        let bracketed = self.term.bracketed_paste();
        let mut out: Vec<u8> = vec![];
        for ev in events {
            match ev {
                egui::Event::Text(t) => out.extend(t.as_bytes()),
                egui::Event::Paste(t) => out.extend(kconnect_term::encode_paste(&t, bracketed)),
                egui::Event::Copy => {
                    if let (Some(a), Some(b)) = (self.sel_start, self.sel_end) {
                        ui.ctx().copy_text(self.term.screen().selection_text(a, b));
                    }
                }
                egui::Event::Key { key, pressed: true, modifiers, .. } => {
                    let m = Mods { ctrl: modifiers.ctrl, alt: modifiers.alt, shift: modifiers.shift };
                    // Ctrl+Maj+C / Ctrl+Maj+V : copier / coller (Ctrl+C reste ^C pour le distant)
                    if modifiers.ctrl && modifiers.shift && key == egui::Key::C {
                        if let (Some(a), Some(b)) = (self.sel_start, self.sel_end) {
                            ui.ctx().copy_text(self.term.screen().selection_text(a, b));
                        }
                        continue;
                    }
                    if (modifiers.ctrl && modifiers.shift && key == egui::Key::V) || (modifiers.shift && key == egui::Key::Insert) {
                        ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                        continue;
                    }
                    if modifiers.shift && key == egui::Key::PageUp {
                        let (_, rows) = self.term.size();
                        self.term.scroll(rows as i32 / 2);
                        continue;
                    }
                    if modifiers.shift && key == egui::Key::PageDown {
                        let (_, rows) = self.term.size();
                        self.term.scroll(-(rows as i32) / 2);
                        continue;
                    }
                    let special = match key {
                        egui::Key::Enter => Some(Key::Enter),
                        egui::Key::Backspace => Some(Key::Backspace),
                        egui::Key::Tab => Some(Key::Tab),
                        egui::Key::Escape => Some(Key::Escape),
                        egui::Key::ArrowUp => Some(Key::Up),
                        egui::Key::ArrowDown => Some(Key::Down),
                        egui::Key::ArrowLeft => Some(Key::Left),
                        egui::Key::ArrowRight => Some(Key::Right),
                        egui::Key::Home => Some(Key::Home),
                        egui::Key::End => Some(Key::End),
                        egui::Key::PageUp => Some(Key::PageUp),
                        egui::Key::PageDown => Some(Key::PageDown),
                        egui::Key::Insert => Some(Key::Insert),
                        egui::Key::Delete => Some(Key::Delete),
                        egui::Key::F1 => Some(Key::F(1)),
                        egui::Key::F2 => Some(Key::F(2)),
                        egui::Key::F3 => Some(Key::F(3)),
                        egui::Key::F4 => Some(Key::F(4)),
                        egui::Key::F5 => Some(Key::F(5)),
                        egui::Key::F6 => Some(Key::F(6)),
                        egui::Key::F7 => Some(Key::F(7)),
                        egui::Key::F8 => Some(Key::F(8)),
                        egui::Key::F9 => Some(Key::F(9)),
                        egui::Key::F10 => Some(Key::F(10)),
                        egui::Key::F11 => Some(Key::F(11)),
                        egui::Key::F12 => Some(Key::F(12)),
                        _ => None,
                    };
                    if let Some(k) = special {
                        out.extend(kconnect_term::encode_key(k, m, app_cursor));
                    } else if modifiers.ctrl || modifiers.alt {
                        // Ctrl+lettre : egui n'émet pas d'événement Text
                        if let Some(ch) = key_char(key) {
                            out.extend(kconnect_term::encode_char(ch, m));
                        }
                    }
                }
                _ => {}
            }
        }
        if !out.is_empty() {
            self.term.scroll_to_bottom();
            self.sel_start = None;
            self.sel_end = None;
            self.send(out);
        }
    }
}

fn key_char(k: egui::Key) -> Option<char> {
    let name = k.name();
    let mut it = name.chars();
    let c = it.next()?;
    if it.next().is_none() { Some(c.to_ascii_lowercase()) } else {
        match k {
            egui::Key::OpenBracket => Some('['),
            egui::Key::CloseBracket => Some(']'),
            egui::Key::Backslash => Some('\\'),
            egui::Key::Minus => Some('-'),
            egui::Key::Space => Some(' '),
            _ => None,
        }
    }
}
