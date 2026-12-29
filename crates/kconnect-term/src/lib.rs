//! Émulateur de terminal de kconnect : moteur VT `alacritty_terminal` (Rust),
//! instantané de l'écran pour le rendu, encodage des touches (xterm).
//! Indépendant de l'interface graphique : testable sans affichage.

use std::sync::{Arc, Mutex};

use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::{Dimensions, Scroll};
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::cell::Flags;
use alacritty_terminal::term::{Config, Term, TermMode};
use alacritty_terminal::vte::ansi::{Color, NamedColor, Processor, Rgb, StdSyncHandler};

#[derive(Clone, Default)]
struct Listener(Arc<Mutex<Events>>);

#[derive(Default)]
struct Events {
    responses: Vec<u8>,
    title: Option<String>,
    bell: bool,
    clipboard: Option<String>,
}

impl EventListener for Listener {
    fn send_event(&self, event: Event) {
        let mut e = self.0.lock().unwrap();
        match event {
            Event::PtyWrite(s) => e.responses.extend_from_slice(s.as_bytes()),
            Event::Title(t) => e.title = Some(t),
            Event::ResetTitle => e.title = None,
            Event::Bell => e.bell = true,
            Event::ClipboardStore(_, s) => e.clipboard = Some(s),
            _ => {}
        }
    }
}

struct Size {
    cols: usize,
    rows: usize,
}

impl Dimensions for Size {
    fn total_lines(&self) -> usize {
        self.rows
    }
    fn screen_lines(&self) -> usize {
        self.rows
    }
    fn columns(&self) -> usize {
        self.cols
    }
}

/// Palette sombre de kconnect (16 couleurs ANSI + premier plan / fond).
#[derive(Debug, Clone)]
pub struct Palette {
    pub ansi: [[u8; 3]; 16],
    pub fg: [u8; 3],
    pub bg: [u8; 3],
    pub cursor: [u8; 3],
}

impl Default for Palette {
    fn default() -> Self {
        Self {
            ansi: [
                [0x1b, 0x26, 0x2c], [0xe8, 0x5a, 0x4f], [0x5e, 0xc2, 0x6a], [0xf2, 0xc0, 0x4c],
                [0x49, 0xaf, 0xd9], [0xb3, 0x8b, 0xd9], [0x3d, 0xc9, 0xc4], [0xc8, 0xd2, 0xd8],
                [0x56, 0x6b, 0x78], [0xff, 0x7b, 0x70], [0x83, 0xe0, 0x8d], [0xff, 0xd8, 0x75],
                [0x7c, 0xc8, 0xec], [0xcf, 0xae, 0xf0], [0x6f, 0xe3, 0xde], [0xf4, 0xf7, 0xf9],
            ],
            fg: [0xd8, 0xe1, 0xe6],
            bg: [0x0d, 0x16, 0x1b],
            cursor: [0x49, 0xaf, 0xd9],
        }
    }
}

impl Palette {
    /// Palette claire : fond blanc cassé, couleurs ANSI foncées lisibles (>= 4,5:1 sur le fond, sauf « blanc »).
    pub fn light() -> Self {
        Self {
            ansi: [
                [0x14, 0x21, 0x2b], [0xb3, 0x26, 0x1e], [0x1d, 0x75, 0x31], [0x85, 0x5c, 0x00],
                [0x0b, 0x5f, 0xae], [0x7b, 0x3f, 0xb5], [0x00, 0x6e, 0x75], [0xd4, 0xdc, 0xe2],
                [0x4f, 0x5f, 0x6b], [0xc9, 0x35, 0x2a], [0x1f, 0x7f, 0x38], [0x94, 0x66, 0x00],
                [0x1a, 0x68, 0xb8], [0x8a, 0x44, 0xc4], [0x00, 0x7a, 0x82], [0xf4, 0xf7, 0xf9],
            ],
            fg: [0x14, 0x21, 0x2b],
            bg: [0xfb, 0xfc, 0xfd],
            cursor: [0x00, 0x6a, 0x9e],
        }
    }

    fn indexed(&self, i: u8) -> [u8; 3] {
        match i {
            0..=15 => self.ansi[i as usize],
            16..=231 => {
                let i = i - 16;
                let c = |v: u8| if v == 0 { 0 } else { 55 + v * 40 };
                [c(i / 36), c((i / 6) % 6), c(i % 6)]
            }
            _ => {
                let v = 8 + (i - 232) * 10;
                [v, v, v]
            }
        }
    }

    fn resolve(&self, c: Color, term_colors: &alacritty_terminal::term::color::Colors) -> [u8; 3] {
        match c {
            Color::Spec(Rgb { r, g, b }) => [r, g, b],
            Color::Indexed(i) => term_colors[i as usize].map(|Rgb { r, g, b }| [r, g, b]).unwrap_or_else(|| self.indexed(i)),
            Color::Named(n) => {
                if let Some(Rgb { r, g, b }) = term_colors[n] {
                    return [r, g, b];
                }
                match n {
                    NamedColor::Foreground | NamedColor::BrightForeground => self.fg,
                    NamedColor::DimForeground => dim(self.fg),
                    NamedColor::Background => self.bg,
                    NamedColor::Cursor => self.cursor,
                    NamedColor::DimBlack => dim(self.ansi[0]),
                    NamedColor::DimRed => dim(self.ansi[1]),
                    NamedColor::DimGreen => dim(self.ansi[2]),
                    NamedColor::DimYellow => dim(self.ansi[3]),
                    NamedColor::DimBlue => dim(self.ansi[4]),
                    NamedColor::DimMagenta => dim(self.ansi[5]),
                    NamedColor::DimCyan => dim(self.ansi[6]),
                    NamedColor::DimWhite => dim(self.ansi[7]),
                    other => {
                        let idx = other as usize;
                        if idx < 16 { self.ansi[idx] } else { self.fg }
                    }
                }
            }
        }
    }
}

fn dim(c: [u8; 3]) -> [u8; 3] {
    [c[0] / 3 * 2, c[1] / 3 * 2, c[2] / 3 * 2]
}

/// Cellule prête à afficher.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CellView {
    pub ch: char,
    pub fg: [u8; 3],
    pub bg: [u8; 3],
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub strike: bool,
    /// Seconde moitié d'un caractère double largeur (ne rien dessiner).
    pub spacer: bool,
    pub wide: bool,
}

/// Instantané de l'écran visible.
#[derive(Debug, Clone)]
pub struct Screen {
    pub cols: usize,
    pub rows: usize,
    pub cells: Vec<Vec<CellView>>,
    pub cursor: Option<(usize, usize)>,
    pub display_offset: usize,
}

impl Screen {
    /// Texte d'une ligne (sans espaces de fin).
    pub fn line_text(&self, row: usize) -> String {
        self.cells.get(row).map(|r| r.iter().filter(|c| !c.spacer).map(|c| c.ch).collect::<String>().trim_end().to_string()).unwrap_or_default()
    }

    pub fn text(&self) -> String {
        (0..self.rows).map(|r| self.line_text(r)).collect::<Vec<_>>().join("\n")
    }

    /// Texte d'une sélection (ligne, colonne) début → fin incluse, en flux.
    pub fn selection_text(&self, a: (usize, usize), b: (usize, usize)) -> String {
        let (s, e) = if a <= b { (a, b) } else { (b, a) };
        let mut out = String::new();
        for row in s.0..=e.0.min(self.rows.saturating_sub(1)) {
            let line = &self.cells[row];
            let from = if row == s.0 { s.1 } else { 0 };
            let to = if row == e.0 { (e.1 + 1).min(line.len()) } else { line.len() };
            let seg: String = line[from.min(to)..to].iter().filter(|c| !c.spacer).map(|c| c.ch).collect();
            out.push_str(seg.trim_end());
            if row != e.0 {
                out.push('\n');
            }
        }
        out
    }
}

/// Terminal : état VT + analyseur.
pub struct Terminal {
    term: Term<Listener>,
    parser: Processor<StdSyncHandler>,
    events: Listener,
    pub palette: Palette,
    cols: usize,
    rows: usize,
}

impl Terminal {
    pub fn new(cols: usize, rows: usize, scrollback: usize) -> Self {
        let events = Listener::default();
        let config = Config { scrolling_history: scrollback, ..Default::default() };
        let term = Term::new(config, &Size { cols, rows }, events.clone());
        Self { term, parser: Processor::new(), events, palette: Palette::default(), cols, rows }
    }

    pub fn size(&self) -> (usize, usize) {
        (self.cols, self.rows)
    }

    /// Données reçues du distant.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.advance(&mut self.term, bytes);
    }

    /// Réponses que le terminal doit renvoyer au distant (DA, DSR…).
    pub fn take_responses(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.events.0.lock().unwrap().responses)
    }

    pub fn title(&self) -> Option<String> {
        self.events.0.lock().unwrap().title.clone()
    }

    pub fn take_bell(&mut self) -> bool {
        std::mem::take(&mut self.events.0.lock().unwrap().bell)
    }

    /// Texte demandé par OSC 52 (copie vers le presse-papiers local).
    pub fn take_clipboard(&mut self) -> Option<String> {
        self.events.0.lock().unwrap().clipboard.take()
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let (cols, rows) = (cols.max(2), rows.max(1));
        if (cols, rows) != (self.cols, self.rows) {
            self.cols = cols;
            self.rows = rows;
            self.term.resize(Size { cols, rows });
        }
    }

    /// Défilement de l'historique (positif = vers le haut).
    pub fn scroll(&mut self, lines: i32) {
        self.term.scroll_display(Scroll::Delta(lines));
    }

    pub fn scroll_to_bottom(&mut self) {
        self.term.scroll_display(Scroll::Bottom);
    }

    pub fn mode(&self) -> TermMode {
        *self.term.mode()
    }

    pub fn app_cursor(&self) -> bool {
        self.term.mode().contains(TermMode::APP_CURSOR)
    }

    pub fn bracketed_paste(&self) -> bool {
        self.term.mode().contains(TermMode::BRACKETED_PASTE)
    }

    pub fn screen(&self) -> Screen {
        let content = self.term.renderable_content();
        let colors = content.colors;
        let offset = content.display_offset;
        let mut cells = vec![vec![CellView { ch: ' ', fg: self.palette.fg, bg: self.palette.bg, bold: false, italic: false, underline: false, strike: false, spacer: false, wide: false }; self.cols]; self.rows];
        for ic in content.display_iter {
            let row = ic.point.line.0 + offset as i32;
            if row < 0 || row as usize >= self.rows || ic.point.column.0 >= self.cols {
                continue;
            }
            let c = &ic.cell;
            let mut fg = self.palette.resolve(c.fg, colors);
            let mut bg = self.palette.resolve(c.bg, colors);
            if c.flags.contains(Flags::BOLD) {
                if let Color::Named(n) = c.fg {
                    let i = n as usize;
                    if i < 8 {
                        fg = self.palette.ansi[i + 8];
                    }
                }
            }
            if c.flags.contains(Flags::DIM) {
                fg = dim(fg);
            }
            if c.flags.contains(Flags::INVERSE) {
                std::mem::swap(&mut fg, &mut bg);
            }
            if c.flags.contains(Flags::HIDDEN) {
                fg = bg;
            }
            cells[row as usize][ic.point.column.0] = CellView {
                ch: if c.c == '\0' { ' ' } else { c.c },
                fg,
                bg,
                bold: c.flags.contains(Flags::BOLD),
                italic: c.flags.contains(Flags::ITALIC),
                underline: c.flags.intersects(Flags::ALL_UNDERLINES),
                strike: c.flags.contains(Flags::STRIKEOUT),
                spacer: c.flags.intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER),
                wide: c.flags.contains(Flags::WIDE_CHAR),
            };
        }
        let cur = content.cursor.point;
        let cursor_row = cur.line.0 + offset as i32;
        let cursor = (content.mode.contains(TermMode::SHOW_CURSOR) && cursor_row >= 0 && (cursor_row as usize) < self.rows)
            .then_some((cursor_row as usize, cur.column.0));
        Screen { cols: self.cols, rows: self.rows, cells, cursor, display_offset: offset }
    }

    /// Caractère à une position (tests).
    pub fn char_at(&self, row: usize, col: usize) -> char {
        self.term.grid()[Point::new(Line(row as i32), Column(col))].c
    }
}

/// Touches spéciales indépendantes de l'interface graphique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Enter,
    Backspace,
    Tab,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Insert,
    Delete,
    F(u8),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Mods {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

/// Encode une touche spéciale en séquence xterm.
pub fn encode_key(key: Key, m: Mods, app_cursor: bool) -> Vec<u8> {
    let modcode = 1 + (m.shift as u8) + 2 * (m.alt as u8) + 4 * (m.ctrl as u8);
    let csi_mod = |final_: char| -> Vec<u8> {
        if modcode > 1 { format!("\x1b[1;{modcode}{final_}").into_bytes() } else if app_cursor { format!("\x1bO{final_}").into_bytes() } else { format!("\x1b[{final_}").into_bytes() }
    };
    let tilde = |n: u8| -> Vec<u8> { if modcode > 1 { format!("\x1b[{n};{modcode}~").into_bytes() } else { format!("\x1b[{n}~").into_bytes() } };
    match key {
        Key::Enter => b"\r".to_vec(),
        Key::Backspace => if m.ctrl { vec![0x08] } else { vec![0x7f] },
        Key::Tab => if m.shift { b"\x1b[Z".to_vec() } else { b"\t".to_vec() },
        Key::Escape => vec![0x1b],
        Key::Up => csi_mod('A'),
        Key::Down => csi_mod('B'),
        Key::Right => csi_mod('C'),
        Key::Left => csi_mod('D'),
        Key::Home => csi_mod('H'),
        Key::End => csi_mod('F'),
        Key::Insert => tilde(2),
        Key::Delete => tilde(3),
        Key::PageUp => tilde(5),
        Key::PageDown => tilde(6),
        Key::F(n @ 1..=4) => {
            let f = [b'P', b'Q', b'R', b'S'][(n - 1) as usize] as char;
            if modcode > 1 { format!("\x1b[1;{modcode}{f}").into_bytes() } else { format!("\x1bO{f}").into_bytes() }
        }
        Key::F(n) => {
            let code = match n {
                5 => 15, 6 => 17, 7 => 18, 8 => 19, 9 => 20, 10 => 21, 11 => 23, 12 => 24, _ => return vec![],
            };
            tilde(code)
        }
    }
}

/// Encode un caractère saisi (Ctrl+lettre → code de contrôle, Alt → préfixe ESC).
pub fn encode_char(c: char, m: Mods) -> Vec<u8> {
    let mut out = vec![];
    if m.alt {
        out.push(0x1b);
    }
    if m.ctrl {
        let l = c.to_ascii_lowercase();
        let code = match l {
            'a'..='z' => Some(l as u8 - b'a' + 1),
            '@' | ' ' | '2' => Some(0),
            '[' | '3' => Some(0x1b),
            '\\' | '4' => Some(0x1c),
            ']' | '5' => Some(0x1d),
            '^' | '6' => Some(0x1e),
            '_' | '-' | '7' => Some(0x1f),
            _ => None,
        };
        if let Some(code) = code {
            out.push(code);
            return out;
        }
    }
    let mut b = [0u8; 4];
    out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
    out
}

/// Prépare un collage (mode « bracketed paste » si le distant l'a activé).
pub fn encode_paste(text: &str, bracketed: bool) -> Vec<u8> {
    let t = text.replace("\r\n", "\r").replace('\n', "\r");
    if bracketed {
        let clean = t.replace("\x1b[201~", "");
        format!("\x1b[200~{clean}\x1b[201~").into_bytes()
    } else {
        t.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vt_basics_colors_cursor_and_resize() {
        let mut t = Terminal::new(20, 5, 100);
        t.feed(b"hello\r\n\x1b[31mred\x1b[0m \x1b[1;38;2;1;2;3mrgb\x1b[0m");
        let s = t.screen();
        assert_eq!(s.line_text(0), "hello");
        assert_eq!(s.line_text(1), "red rgb");
        assert_eq!(s.cells[1][0].fg, t.palette.ansi[1]);
        assert_eq!(s.cells[1][4].fg, [1, 2, 3]);
        assert!(s.cells[1][4].bold);
        assert_eq!(s.cursor, Some((1, 7)));
        // effacement et positionnement
        t.feed(b"\x1b[2J\x1b[3;5HX");
        assert_eq!(t.screen().cells[2][4].ch, 'X');
        t.resize(40, 10);
        assert_eq!(t.screen().cols, 40);
    }

    #[test]
    fn scrollback_and_alt_screen() {
        let mut t = Terminal::new(10, 3, 100);
        for i in 0..10 {
            t.feed(format!("l{i}\r\n").as_bytes());
        }
        assert_eq!(t.screen().line_text(0), "l8");
        t.scroll(3);
        assert_eq!(t.screen().line_text(0), "l5");
        t.scroll_to_bottom();
        t.feed(b"\x1b[?1049h");
        assert_eq!(t.screen().text().trim(), "");
        t.feed(b"\x1b[?1049l");
        assert_eq!(t.screen().line_text(0), "l8");
    }

    #[test]
    fn responses_title_and_wide_chars() {
        let mut t = Terminal::new(10, 3, 10);
        t.feed(b"\x1b[6n");
        assert_eq!(t.take_responses(), b"\x1b[1;1R");
        t.feed(b"\x1b]0;mon titre\x07");
        assert_eq!(t.title().as_deref(), Some("mon titre"));
        t.feed("日本".as_bytes());
        let s = t.screen();
        assert_eq!(s.line_text(0), "日本");
        assert!(s.cells[0][1].spacer && s.cells[0][0].wide);
        assert_eq!(s.selection_text((0, 0), (0, 3)), "日本");
    }

    #[test]
    fn key_encoding() {
        assert_eq!(encode_key(Key::Up, Mods::default(), false), b"\x1b[A");
        assert_eq!(encode_key(Key::Up, Mods::default(), true), b"\x1bOA");
        assert_eq!(encode_key(Key::Right, Mods { ctrl: true, ..Default::default() }, false), b"\x1b[1;5C");
        assert_eq!(encode_key(Key::F(5), Mods::default(), false), b"\x1b[15~");
        assert_eq!(encode_key(Key::F(1), Mods::default(), false), b"\x1bOP");
        assert_eq!(encode_char('c', Mods { ctrl: true, ..Default::default() }), vec![3]);
        assert_eq!(encode_char('x', Mods { alt: true, ..Default::default() }), b"\x1bx");
        assert_eq!(encode_paste("a\nb", true), b"\x1b[200~a\rb\x1b[201~");
        let mut t = Terminal::new(10, 2, 0);
        t.feed(b"\x1b[?1h\x1b[?2004h");
        assert!(t.app_cursor() && t.bracketed_paste());
    }
}
