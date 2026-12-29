//! Onglet de la zone centrale : terminal (SSH/Telnet), fichiers (SFTP/FTP) ou bureau RDP.

use uuid::Uuid;

use crate::files_tab::FilesTab;
use crate::rdp_tab::RdpTab;
use crate::term_tab::{Status, TermTab};
#[cfg(feature = "web")]
use crate::web_tab::WebTab;

pub enum Tab {
    Term(TermTab),
    Files(Box<FilesTab>),
    Rdp(Box<RdpTab>),
    #[cfg(feature = "web")]
    Web(Box<WebTab>),
}

impl Tab {
    pub fn status(&self) -> &Status {
        match self {
            Tab::Term(t) => &t.status,
            Tab::Files(f) => &f.status,
            Tab::Rdp(r) => &r.status,
            #[cfg(feature = "web")]
            Tab::Web(w) => &w.status,
        }
    }
    pub fn conn_id(&self) -> Option<Uuid> {
        match self {
            Tab::Term(t) => t.conn_id,
            Tab::Files(f) => f.conn_id,
            Tab::Rdp(r) => r.conn_id,
            #[cfg(feature = "web")]
            Tab::Web(w) => w.conn_id,
        }
    }
    pub fn title(&self) -> String {
        match self {
            Tab::Term(t) => t.term.title().filter(|s| !s.is_empty()).unwrap_or_else(|| t.title.clone()),
            Tab::Files(f) => kconnect_i18n::tf!("{} (fichiers)", "{} (files)", f.title),
            Tab::Rdp(r) => format!("{} (RDP)", r.title),
            #[cfg(feature = "web")]
            Tab::Web(w) => if w.page_title.is_empty() { format!("{} (Web)", w.title) } else { w.page_title.clone() },
        }
    }
    pub fn poll(&mut self) -> bool {
        match self {
            Tab::Term(t) => t.poll(),
            Tab::Files(f) => f.poll(),
            Tab::Rdp(r) => r.poll(),
            #[cfg(feature = "web")]
            Tab::Web(w) => w.poll(),
        }
    }
    pub fn close(&mut self) {
        match self {
            Tab::Term(t) => t.close(),
            Tab::Files(f) => f.close(),
            Tab::Rdp(r) => r.close(),
            #[cfg(feature = "web")]
            Tab::Web(w) => w.close(),
        }
    }
    pub fn ui(&mut self, ui: &mut egui::Ui) {
        match self {
            Tab::Term(t) => t.ui(ui),
            Tab::Files(f) => f.ui(ui),
            Tab::Rdp(r) => r.ui(ui),
            #[cfg(feature = "web")]
            Tab::Web(w) => w.ui(ui),
        }
    }
    pub fn as_term(&self) -> Option<&TermTab> {
        match self {
            Tab::Term(t) => Some(t),
            _ => None,
        }
    }
    pub fn as_term_mut(&mut self) -> Option<&mut TermTab> {
        match self {
            Tab::Term(t) => Some(t),
            _ => None,
        }
    }
    pub fn as_files(&self) -> Option<&FilesTab> {
        match self {
            Tab::Files(f) => Some(f),
            _ => None,
        }
    }
    pub fn as_files_mut(&mut self) -> Option<&mut FilesTab> {
        match self {
            Tab::Files(f) => Some(f),
            _ => None,
        }
    }
    pub fn as_rdp(&self) -> Option<&RdpTab> {
        match self {
            Tab::Rdp(r) => Some(r),
            _ => None,
        }
    }
    pub fn as_rdp_mut(&mut self) -> Option<&mut RdpTab> {
        match self {
            Tab::Rdp(r) => Some(r),
            _ => None,
        }
    }
    #[cfg(feature = "web")]
    pub fn as_web(&self) -> Option<&WebTab> {
        match self {
            Tab::Web(w) => Some(w),
            _ => None,
        }
    }
    #[cfg(feature = "web")]
    pub fn as_web_mut(&mut self) -> Option<&mut WebTab> {
        match self {
            Tab::Web(w) => Some(w),
            _ => None,
        }
    }
}
