//! Interface de kconnect (egui) ; bibliothèque séparée pour les tests headless.

pub mod about;
pub mod app;
pub mod backup_ui;
pub mod files_tab;
pub mod ports_gen;
pub mod rdp_tab;
pub mod session;
pub mod tabs;
pub mod term_tab;
pub mod theme;
pub mod tree;
pub mod update;
mod update_ui;
#[cfg(feature = "web")]
pub mod web_tab;
#[cfg(feature = "web")]
pub use kconnect_web;
