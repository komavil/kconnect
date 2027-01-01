//! Vues « Ports » et « À propos » : flux réseau de kconnect (tableau 3 colonnes, notes, lien vers les schémas)
//! et informations sur le logiciel (version, auteurs, licence, code source, slogan), en français et en anglais.
//!
//! Le contenu de la page Ports vient de `ports_gen.rs`, généré par `tools/docs/schema-ports.py` à partir de
//! `tools/docs/ports_data.py` (même source que docs/ports.md, docs/ports.html et docs/images/ports-*.svg).
//! Interface egui sans web : tableau en texte ici, schémas de topologie dans docs/ports.md (lien) et dans
//! docs/ports.html (page complète, ouverte dans le navigateur).

use egui::{Pos2, RichText, Shape, Stroke, Ui, pos2, vec2};

use crate::ports_gen;
use crate::theme;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const LICENCE: &str = "AGPL-3.0-or-later";
pub const URL_LICENCE: &str = "https://www.gnu.org/licenses/agpl-3.0.html";
pub const URL_SITE: &str = "https://komavil.eu/fr/kconnect/";
pub const URL_SITE_EN: &str = "https://komavil.eu/en/kconnect/";
pub const URL_SOURCE: &str = "https://github.com/komavil/kconnect";
pub const URL_DOC_PORTS: &str = "https://github.com/komavil/kconnect/blob/main/docs/ports.md";
pub const URL_DOC_PORTS_EN: &str = "https://github.com/komavil/kconnect/blob/main/docs/ports.en.md";
/// Page autonome complète (thème clair / sombre, FR / EN), recopiée dans le dossier de données pour être ouverte.
const PAGE_HTML: &str = include_str!("../../../docs/ports.html");

/// Une ligne du tableau des flux : « source → destination », port, protocole, optionnel, note courte.
pub struct Ligne {
    pub flux: &'static str,
    pub port: &'static str,
    pub proto: &'static str,
    pub opt: bool,
    pub note: &'static str,
}

pub struct PortsPage {
    pub titre: &'static str,
    pub intro: &'static str,
    pub flux_titre: &'static str,
    pub notes_titre: &'static str,
    pub option: &'static str,
    pub copier: &'static str,
    pub copie_ok: &'static str,
    pub marques: &'static str,
    pub entetes: [&'static str; 3],
    pub lignes: &'static [Ligne],
    pub notes: &'static [&'static str],
    /// Liste texte pour les admins pare-feu (bouton Copier), identique à celle de docs/ports.html.
    pub copie: &'static str,
}

pub fn page(en: bool) -> &'static PortsPage {
    if en { &ports_gen::EN } else { &ports_gen::FR }
}

/// Langue du système : anglais sauf locale française (voir `kconnect_i18n::system`).
pub fn langue_systeme_en() -> bool {
    kconnect_i18n::system() == kconnect_i18n::Lang::En
}

/// Ouvre une adresse ou un fichier avec l'application par défaut du système (sans passer par un shell).
pub fn ouvrir(cible: &str) -> std::io::Result<()> {
    #[cfg(windows)]
    let prog = "explorer";
    #[cfg(not(windows))]
    let prog = "xdg-open";
    std::process::Command::new(prog).arg(cible).spawn().map(|_| ())
}

/// Recopie la page Ports complète à côté des données de kconnect et renvoie son chemin.
pub fn ecrire_page_html(dossier: &std::path::Path) -> std::io::Result<std::path::PathBuf> {
    let p = dossier.join("kconnect-ports.html");
    std::fs::write(&p, PAGE_HTML)?;
    Ok(p)
}

fn choix_langue(ui: &mut Ui, en: &mut bool) {
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        ui.selectable_value(en, true, "EN");
        ui.selectable_value(en, false, "FR");
    });
}

/// Schémas et tableau publiés (docs/ports.md en français, docs/ports.en.md en anglais).
pub fn url_doc_ports(en: bool) -> &'static str {
    if en { URL_DOC_PORTS_EN } else { URL_DOC_PORTS }
}

/// Vue « Ports » : tableau 3 colonnes en texte (Source → Destination | Port | Protocole), notes, bouton Copier,
/// lien vers docs/ports.md et page complète avec les schémas (docs/ports.html dans le navigateur).
/// Renvoie `Some(PortsAction)` si l'utilisateur demande la page complète ou le lien.
pub fn ports_view(ui: &mut Ui, en: &mut bool) -> Option<PortsAction> {
    let mut action = None;
    let p = page(*en);
    ui.horizontal(|ui| {
        ui.heading(format!("kconnect — {}", p.titre));
        choix_langue(ui, en);
    });
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(p.intro).size(13.5)).wrap());
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button(if *en { "Diagrams: open the full page (browser)" } else { "Schémas : ouvrir la page complète (navigateur)" }).clicked() {
                action = Some(PortsAction::PageComplete);
            }
            let doc = url_doc_ports(*en);
            if ui.link(if *en { "docs/ports.en.md (diagrams and table)" } else { "docs/ports.md (schémas et tableau)" }).on_hover_text(doc).clicked() {
                action = Some(PortsAction::Lien(doc));
            }
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            theme::section(ui, p.flux_titre);
            let id = egui::Id::unique("ports-copie");
            let fait = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
            if ui.small_button(if fait { p.copie_ok } else { p.copier }).clicked() {
                ui.ctx().copy_text(p.copie.to_string());
                ui.data_mut(|d| d.insert_temp(id, true));
            }
        });
        egui::Frame::new().fill(theme::card()).inner_margin(8.0).corner_radius(4.0).show(ui, |ui| {
            egui::Grid::new("ports-flux").striped(true).num_columns(3).spacing(vec2(18.0, 6.0)).show(ui, |ui| {
                for (i, h) in p.entetes.iter().enumerate() {
                    ui.scope(|ui| {
                        // colonne Source -> Destination assez large pour tenir sur une ligne
                        ui.set_min_width(if i == 0 { 560.0 } else { 90.0 });
                        ui.label(RichText::new(*h).strong().size(13.0));
                    });
                }
                ui.end_row();
                for l in p.lignes {
                    ui.vertical(|ui| {
                        ui.set_min_width(560.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(l.flux).size(13.0));
                            if l.opt {
                                ui.label(RichText::new(p.option).size(12.0).italics().color(theme::text_dim()));
                            }
                        });
                        if !l.note.is_empty() {
                            ui.label(RichText::new(l.note).size(12.0).color(theme::text_dim()));
                        }
                    });
                    ui.label(RichText::new(l.port).size(13.0).monospace());
                    ui.label(RichText::new(l.proto).size(13.0).monospace());
                    ui.end_row();
                }
            });
        });
        ui.add_space(8.0);
        theme::section(ui, p.notes_titre);
        for n in p.notes {
            ui.add(egui::Label::new(RichText::new(format!("• {n}")).size(13.0)).wrap());
        }
        ui.add_space(10.0);
        ui.add(egui::Label::new(RichText::new(p.marques).size(12.0).color(theme::text_dim())).wrap());
        ui.add_space(20.0);
    });
    action
}

/// Demande de la vue « Ports » : page complète (docs/ports.html recopiée puis ouverte) ou lien publié.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortsAction {
    PageComplete,
    Lien(&'static str),
}

pub struct TextesApropos {
    pub titre: &'static str,
    pub desc: &'static str,
    pub version: &'static str,
    pub auteurs_lib: &'static str,
    pub auteurs: &'static str,
    pub licence_lib: &'static str,
    pub licence_texte: &'static str,
    pub site_lib: &'static str,
    pub source_lib: &'static str,
    pub slogan: &'static str,
    pub slogan_detail: &'static str,
}

pub const APROPOS_FR: TextesApropos = TextesApropos {
    titre: "À propos",
    desc: "Client unifié pour l'ingénieur infra : SSH, Telnet, SFTP, FTP, FTPS, RDP et Web dans une seule fenêtre.",
    version: "Version",
    auteurs_lib: "Auteurs",
    auteurs: "Gregory Roche et Claude Code",
    licence_lib: "Licence",
    licence_texte: "texte de la licence",
    site_lib: "Site web",
    source_lib: "Code source",
    slogan: "L'intelligence artificielle est formidable, ne lui faites pas confiance.",
    slogan_detail: "kconnect a été écrit avec l'aide d'une IA : malgré tous ses talents, elle se trompe parfois, exactement comme les humains. Vérifiez vos sauvegardes 😊",
};

pub const APROPOS_EN: TextesApropos = TextesApropos {
    titre: "About",
    desc: "Unified client for infrastructure engineers: SSH, Telnet, SFTP, FTP, FTPS, RDP and Web in one window.",
    version: "Version",
    auteurs_lib: "Authors",
    auteurs: "Gregory Roche and Claude Code",
    licence_lib: "License",
    licence_texte: "license text",
    site_lib: "Website",
    source_lib: "Source code",
    slogan: "Artificial intelligence is amazing — don't trust it.",
    slogan_detail: "kconnect was written with the help of an AI: for all its talents, it sometimes gets things wrong, exactly like humans do. Check your backups 😊",
};

/// Vue « À propos ». Renvoie l'adresse à ouvrir si un lien est cliqué.
pub fn apropos_view(ui: &mut Ui, en: &mut bool) -> Option<&'static str> {
    let t = if *en { &APROPOS_EN } else { &APROPOS_FR };
    let mut lien = None;
    ui.horizontal(|ui| {
        ui.heading(t.titre);
        choix_langue(ui, en);
    });
    ui.add_space(8.0);
    egui::Frame::new().fill(theme::card()).inner_margin(16.0).corner_radius(4.0).show(ui, |ui| {
        ui.set_max_width(760.0);
        ui.label(RichText::new("kconnect").size(24.0).color(theme::text()));
        ui.add(egui::Label::new(RichText::new(t.desc).size(13.5).color(theme::text_dim())).wrap());
        ui.add_space(10.0);
        egui::Grid::new("apropos").num_columns(2).spacing(vec2(18.0, 8.0)).show(ui, |ui| {
            ui.label(RichText::new(t.version).color(theme::text_dim()));
            ui.label(RichText::new(VERSION).monospace());
            ui.end_row();
            ui.label(RichText::new(t.auteurs_lib).color(theme::text_dim()));
            ui.label(t.auteurs);
            ui.end_row();
            ui.label(RichText::new(t.licence_lib).color(theme::text_dim()));
            ui.horizontal(|ui| {
                ui.label(RichText::new(LICENCE).monospace());
                if ui.link(t.licence_texte).on_hover_text(URL_LICENCE).clicked() {
                    lien = Some(URL_LICENCE);
                }
            });
            ui.end_row();
            ui.label(RichText::new(t.site_lib).color(theme::text_dim()));
            let site = if *en { URL_SITE_EN } else { URL_SITE };
            if ui.link(site).clicked() {
                lien = Some(site);
            }
            ui.end_row();
            ui.label(RichText::new(t.source_lib).color(theme::text_dim()));
            if ui.link(URL_SOURCE).clicked() {
                lien = Some(URL_SOURCE);
            }
            ui.end_row();
        });
        ui.add_space(8.0);
        // logos des schémas de la page Ports (Simple Icons, CC0) : mention des marques
        ui.add(egui::Label::new(RichText::new(page(*en).marques).size(12.0).color(theme::text_dim())).wrap());
        ui.add_space(14.0);
        // slogan en citation : filet d'accent à gauche, deux lignes
        let haut = ui.cursor().min;
        let rep = ui.horizontal(|ui| {
            ui.add_space(14.0);
            ui.vertical(|ui| {
                let cite = if *en { format!("\u{201c}{}\u{201d}", t.slogan) } else { format!("« {} »", t.slogan) };
                ui.add(egui::Label::new(RichText::new(cite).size(15.0).italics().color(theme::text())).wrap());
                // les polices embarquées d'egui n'ont pas l'émoji : il est dessiné à la main en fin de phrase
                let (texte, emoji) = match t.slogan_detail.strip_suffix('\u{1F60A}') {
                    Some(d) => (d.trim_end(), true),
                    None => (t.slogan_detail, false),
                };
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.add(egui::Label::new(RichText::new(texte).size(13.0).color(theme::text_dim())).wrap());
                    if emoji {
                        sourire(ui);
                    }
                });
            });
        });
        let bas = rep.response.rect.bottom();
        ui.painter().line_segment([pos2(haut.x + 2.0, haut.y), pos2(haut.x + 2.0, bas)], Stroke::new(3.0, theme::accent()));
    });
    lien
}

/// Petit visage souriant (remplace l'émoji « 😊 » absent des polices d'egui).
fn sourire(ui: &mut Ui) {
    let (resp, p) = ui.allocate_painter(vec2(15.0, 15.0), egui::Sense::hover());
    let c = resp.rect.center();
    let st = Stroke::new(1.3, theme::warn());
    p.circle_stroke(c, 6.5, st);
    p.circle_filled(c + vec2(-2.3, -1.6), 1.0, theme::warn());
    p.circle_filled(c + vec2(2.3, -1.6), 1.0, theme::warn());
    let arc: Vec<Pos2> = (0..=8).map(|i| {
        let a = std::f32::consts::PI * (0.15 + 0.7 * i as f32 / 8.0);
        c + vec2(3.6 * a.cos(), 3.6 * a.sin() - 0.2)
    }).collect();
    p.add(Shape::line(arc, st));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pages_ports_completes() {
        for en in [false, true] {
            let p = page(en);
            assert!(!p.lignes.is_empty() && !p.notes.is_empty());
            for l in p.lignes {
                assert!(l.flux.contains(" -> ") && !l.port.is_empty() && !l.proto.is_empty(), "{}", l.flux);
                // la liste du bouton Copier reprend chaque ligne du tableau
                assert!(p.copie.contains(&format!("{} | {}", l.port, l.proto)), "{}", l.flux);
            }
            // aucune commande d'ouverture de ports
            for mot in ["nft ", "iptables", "ufw ", "firewall-cmd", "netsh", "New-NetFirewallRule"] {
                assert!(!p.copie.contains(mot) && !p.notes.iter().any(|n| n.contains(mot)), "{mot}");
            }
            assert!(p.marques.contains("Simple Icons"));
            assert!(url_doc_ports(en).ends_with(if en { "docs/ports.en.md" } else { "docs/ports.md" }));
        }
        assert_eq!(page(false).entetes, ["Source -> Destination", "Port", "Protocole"]);
        assert_eq!(page(true).entetes, ["Source -> Destination", "Port", "Protocol"]);
    }

    #[test]
    fn apropos_textes_exacts() {
        assert_eq!(APROPOS_FR.auteurs, "Gregory Roche et Claude Code");
        assert_eq!(APROPOS_EN.auteurs, "Gregory Roche and Claude Code");
        assert!(APROPOS_FR.slogan_detail.starts_with("kconnect a été écrit avec l'aide d'une IA"));
        assert!(APROPOS_EN.slogan_detail.starts_with("kconnect was written with the help of an AI"));
        assert_eq!(LICENCE, "AGPL-3.0-or-later");
    }
}
