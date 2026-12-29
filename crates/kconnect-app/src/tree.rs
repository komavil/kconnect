// SPDX-License-Identifier: AGPL-3.0-or-later
//! Panneau des connexions à gauche : arbre de dossiers dépliable, icône par
//! type (SSH, Telnet, SFTP / FTP / FTPS, RDP, Web), pastille d'état de connexion, recherche en haut, menu au clic
//! droit (et au clavier : touche Menu ou Maj+F10), glisser-déposer entre dossiers, navigation au clavier :
//!
//! | Touche | Effet |
//! |---|---|
//! | Haut / Bas, Début / Fin, Pg préc / Pg suiv | ligne précédente / suivante, première / dernière |
//! | Droite | déplie le dossier, puis va à son premier élément |
//! | Gauche | replie le dossier, sinon remonte au dossier parent |
//! | Entrée | ouvre la connexion, déplie / replie le dossier |
//! | Espace | déplie / replie le dossier |
//! | F2 | modifie la connexion / propriétés du dossier |
//! | Suppr | supprime (après confirmation, l'objet visé rappelé) |
//! | Menu, Maj+F10 | menu de l'élément |
//! | Bas dans la recherche | passe dans l'arbre ; Échap vide la recherche |
//!
//! Le format de `connections.json` ne change pas : l'état déplié des dossiers est rangé à part dans
//! `ui-state.json` (absent = dossiers du premier niveau dépliés, comme avant).

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use egui::{Color32, Id, Pos2, Rect, RichText, Sense, Shape, Stroke, Ui, pos2, vec2};
use kconnect_core::model::{Connection, Protocol, Store};
use kconnect_i18n::{tf, tr};
use uuid::Uuid;

use crate::app::{App, DragItem, Sel, TreeAction};
use crate::term_tab::Status;
use crate::theme;

const ROW_H: f32 = 26.0;
const INDENT: f32 = 16.0;
/// Délai avant qu'un dossier replié s'ouvre sous un élément glissé.
const AUTO_OPEN_MS: u128 = 700;

/// Ligne visible de l'arbre (après filtre et état déplié).
#[derive(Debug, Clone, PartialEq)]
pub struct Row {
    pub sel: Sel,
    pub depth: usize,
    pub parent: Option<Uuid>,
    pub has_children: bool,
    pub open: bool,
    /// Dossier : nombre de connexions qu'il contient (sous-dossiers compris).
    pub count: usize,
}

/// État de l'arbre propre à l'interface (non enregistré dans `connections.json`).
#[derive(Default)]
pub struct TreeUi {
    pub expanded: HashSet<Uuid>,
    loaded: bool,
    focus_to: Option<Sel>,
    menu_at: Option<(Option<Sel>, Pos2)>,
    pub confirm_delete: Option<Sel>,
    hover_open: Option<(Uuid, Instant)>,
    /// Menu demandé au clavier (touche Menu, Maj+F10) : ouvert à l'image suivante.
    kb_menu: Option<Sel>,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct UiStateFile {
    #[serde(default)]
    tree_expanded: Vec<Uuid>,
    #[serde(default)]
    tree_initialized: bool,
}

impl TreeUi {
    /// Lit l'état déplié dans `ui-state.json` ; fichier absent = dossiers du premier niveau dépliés.
    pub fn load(path: &std::path::Path, store: &Store) -> Self {
        let f: UiStateFile = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let expanded = if f.tree_initialized {
            f.tree_expanded.into_iter().collect()
        } else {
            store.folders.iter().filter(|x| x.parent.is_none()).map(|x| x.id).collect()
        };
        Self { expanded, loaded: true, ..Default::default() }
    }

    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        let mut v: Vec<Uuid> = self.expanded.iter().copied().collect();
        v.sort();
        // les autres clés éventuelles du fichier sont gardées
        let mut doc: serde_json::Value = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).filter(|v: &serde_json::Value| v.is_object()).unwrap_or_else(|| serde_json::json!({}));
        doc["tree_expanded"] = serde_json::json!(v);
        doc["tree_initialized"] = serde_json::json!(true);
        let b = serde_json::to_vec_pretty(&doc).map_err(std::io::Error::other)?;
        kconnect_core::vault::atomic_write(path, &b).map_err(std::io::Error::other)
    }
}

/// La connexion correspond-elle à la recherche (nom, hôte ou protocole, en minuscules) ?
pub fn conn_matches(c: &Connection, filter: &str) -> bool {
    c.name.to_lowercase().contains(filter) || c.host.to_lowercase().contains(filter) || c.protocol.label().to_lowercase().contains(filter)
}

fn count_in(store: &Store, fid: Uuid, guard: usize) -> usize {
    if guard > 256 {
        return 0;
    }
    store.connections.iter().filter(|c| c.folder == Some(fid)).count() + store.folders.iter().filter(|f| f.parent == Some(fid)).map(|f| count_in(store, f.id, guard + 1)).sum::<usize>()
}

fn folder_hits(store: &Store, fid: Uuid, filter: &str, guard: usize) -> bool {
    guard <= 256
        && (store.connections.iter().any(|c| c.folder == Some(fid) && conn_matches(c, filter))
            || store.folders.iter().any(|f| f.parent == Some(fid) && (f.name.to_lowercase().contains(filter) || folder_hits(store, f.id, filter, guard + 1))))
}

/// Lignes visibles : dossiers puis connexions, triés par nom. Avec une recherche, les dossiers qui contiennent un
/// résultat sont ouverts ; un dossier dont le nom correspond montre tout son contenu.
pub fn visible_rows(store: &Store, expanded: &HashSet<Uuid>, filter: &str) -> Vec<Row> {
    let filter = filter.trim().to_lowercase();
    let mut out = vec![];
    walk(store, None, 0, expanded, &filter, false, &mut out);
    out
}

fn walk(store: &Store, parent: Option<Uuid>, depth: usize, expanded: &HashSet<Uuid>, filter: &str, all: bool, out: &mut Vec<Row>) {
    if depth > 64 {
        return;
    }
    let mut folders: Vec<_> = store.folders.iter().filter(|f| f.parent == parent).collect();
    folders.sort_by_key(|f| f.name.to_lowercase());
    for f in folders {
        let name_hit = !filter.is_empty() && f.name.to_lowercase().contains(filter);
        if !filter.is_empty() && !all && !name_hit && !folder_hits(store, f.id, filter, 0) {
            continue;
        }
        let has_children = store.connections.iter().any(|c| c.folder == Some(f.id)) || store.folders.iter().any(|x| x.parent == Some(f.id));
        let open = has_children && (!filter.is_empty() || expanded.contains(&f.id));
        out.push(Row { sel: Sel::Folder(f.id), depth, parent, has_children, open, count: count_in(store, f.id, 0) });
        if open {
            walk(store, Some(f.id), depth + 1, expanded, filter, all || name_hit, out);
        }
    }
    let mut conns: Vec<_> = store.connections.iter().filter(|c| c.folder == parent && (filter.is_empty() || all || conn_matches(c, filter))).collect();
    conns.sort_by_key(|c| c.name.to_lowercase());
    for c in conns {
        out.push(Row { sel: Sel::Conn(c.id), depth, parent, has_children: false, open: false, count: 0 });
    }
}

/// Touche de navigation dans l'arbre.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Left,
    Right,
}

/// Résultat d'une touche de navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavOut {
    Select(Sel),
    Expand(Uuid),
    Collapse(Uuid),
}

/// Navigation au clavier (logique pure, testée) : `page` = nombre de lignes d'une page.
pub fn navigate(rows: &[Row], cur: Option<Sel>, key: Nav, page: usize) -> Option<NavOut> {
    if rows.is_empty() {
        return None;
    }
    let Some(i) = cur.and_then(|s| rows.iter().position(|r| r.sel == s)) else {
        return Some(NavOut::Select(rows[0].sel));
    };
    let last = rows.len() - 1;
    let sel = |j: usize| Some(NavOut::Select(rows[j].sel));
    let r = &rows[i];
    match key {
        Nav::Up => sel(i.saturating_sub(1)),
        Nav::Down => sel((i + 1).min(last)),
        Nav::Home => sel(0),
        Nav::End => sel(last),
        Nav::PageUp => sel(i.saturating_sub(page.max(1))),
        Nav::PageDown => sel((i + page.max(1)).min(last)),
        Nav::Right => match r.sel {
            Sel::Folder(f) if r.has_children && !r.open => Some(NavOut::Expand(f)),
            Sel::Folder(_) if r.open && i < last && rows[i + 1].depth > r.depth => sel(i + 1),
            _ => None,
        },
        Nav::Left => match r.sel {
            Sel::Folder(f) if r.open => Some(NavOut::Collapse(f)),
            _ => r.parent.map(|p| NavOut::Select(Sel::Folder(p))),
        },
    }
}

/// Dossiers où l'on peut déplacer `item` (chemin lisible, identifiant ; `None` = racine).
pub fn move_targets(store: &Store, item: DragItem) -> Vec<(String, Option<Uuid>)> {
    let mut v: Vec<(String, Option<Uuid>)> = store
        .folders
        .iter()
        .filter(|f| match item {
            DragItem::Folder(id) => f.id != id && store.can_move_folder(id, Some(f.id)),
            DragItem::Conn(_) => true,
        })
        .map(|f| (store.folder_path(Some(f.id)), Some(f.id)))
        .collect();
    v.sort_by_key(|(p, _)| p.to_lowercase());
    v.insert(0, (tr("(racine)", "(root)").to_string(), None));
    v
}

/// État de connexion le plus parlant des onglets d'une connexion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Live {
    Error,
    Connecting,
    Connected,
}

fn row_id(sel: Sel) -> Id {
    match sel {
        Sel::Folder(u) | Sel::Conn(u) => Id::unique(("kc-tree-row", u)),
    }
}

// ------------------------------------------------------------------ icônes ---

#[derive(Clone, Copy)]
enum Icon {
    Folder(bool),
    Proto(Protocol),
}

fn proto_color(p: Protocol) -> Color32 {
    match p {
        Protocol::Ssh => theme::accent(),
        // texte clair sur le réseau : couleur d'avertissement
        Protocol::Telnet | Protocol::Ftp => theme::warn(),
        Protocol::Sftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit => theme::ok(),
        Protocol::Rdp => theme::violet(),
        Protocol::Web => theme::accent(),
    }
}

/// Dessine une icône 16 × 16 dans `r` (traits fins, sans police d'icônes).
fn paint_icon(p: &egui::Painter, r: Rect, icon: Icon) {
    let o = r.min;
    let at = |x: f32, y: f32| pos2(o.x + x, o.y + y);
    match icon {
        Icon::Folder(open) => {
            let c = theme::folder();
            let st = Stroke::new(1.0, theme::folder_edge());
            p.add(Shape::convex_polygon(vec![at(1.0, 3.0), at(6.0, 3.0), at(7.5, 4.5), at(15.0, 4.5), at(15.0, 14.0), at(1.0, 14.0)], c, st));
            if open {
                p.add(Shape::convex_polygon(vec![at(3.0, 7.0), at(16.0, 7.0), at(14.5, 14.0), at(1.0, 14.0)], theme::folder_open(), st));
            }
        }
        Icon::Proto(proto) => {
            let c = proto_color(proto);
            let st = Stroke::new(1.4, c);
            match proto {
                Protocol::Ssh | Protocol::Telnet => {
                    p.rect_stroke(Rect::from_min_max(at(1.0, 2.0), at(15.0, 14.0)), 2.0, st, egui::StrokeKind::Inside);
                    p.add(Shape::line(vec![at(4.0, 6.0), at(6.5, 8.0), at(4.0, 10.0)], st));
                    p.line_segment([at(8.0, 10.5), at(12.0, 10.5)], st);
                }
                Protocol::Sftp | Protocol::Ftp | Protocol::FtpsExplicit | Protocol::FtpsImplicit => {
                    p.add(Shape::closed_line(vec![at(3.0, 1.5), at(10.0, 1.5), at(13.5, 5.0), at(13.5, 14.5), at(3.0, 14.5)], st));
                    p.add(Shape::line(vec![at(10.0, 1.5), at(10.0, 5.0), at(13.5, 5.0)], Stroke::new(1.0, c)));
                    p.add(Shape::line(vec![at(5.5, 9.0), at(8.25, 6.5), at(11.0, 9.0)], st));
                    p.line_segment([at(8.25, 6.5), at(8.25, 12.5)], st);
                }
                Protocol::Rdp => {
                    p.rect_stroke(Rect::from_min_max(at(1.0, 2.0), at(15.0, 11.5)), 1.5, st, egui::StrokeKind::Inside);
                    p.line_segment([at(8.0, 11.5), at(8.0, 13.5)], st);
                    p.line_segment([at(4.5, 14.2), at(11.5, 14.2)], st);
                }
                Protocol::Web => {
                    let ctr = at(8.0, 8.0);
                    p.circle_stroke(ctr, 6.3, st);
                    let ell: Vec<Pos2> = (0..=24).map(|k| {
                        let a = std::f32::consts::TAU * k as f32 / 24.0;
                        pos2(ctr.x + 2.8 * a.cos(), ctr.y + 6.3 * a.sin())
                    }).collect();
                    p.add(Shape::line(ell, Stroke::new(1.0, c)));
                    p.line_segment([at(1.8, 8.0), at(14.2, 8.0)], Stroke::new(1.0, c));
                }
            }
        }
    }
}

fn paint_chevron(p: &egui::Painter, c: Pos2, open: bool, col: Color32) {
    let pts = if open {
        vec![c + vec2(-4.0, -2.0), c + vec2(4.0, -2.0), c + vec2(0.0, 2.5)]
    } else {
        vec![c + vec2(-2.0, -4.0), c + vec2(2.5, 0.0), c + vec2(-2.0, 4.0)]
    };
    p.add(Shape::convex_polygon(pts, col, Stroke::NONE));
}

/// Petit bouton à icône dessinée, avec infobulle et libellé d'accessibilité.
fn icon_button(ui: &mut Ui, label: &str, paint: impl FnOnce(&egui::Painter, Rect, Color32)) -> egui::Response {
    let (rect, r) = ui.allocate_exact_size(vec2(24.0, 24.0), Sense::click());
    r.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, label));
    let col = if r.hovered() || r.has_focus() { theme::text() } else { theme::text_dim() };
    if r.hovered() {
        ui.painter().rect_filled(rect, 3.0, theme::card());
    }
    if r.has_focus() {
        ui.painter().rect_stroke(rect, 3.0, Stroke::new(1.0, theme::accent()), egui::StrokeKind::Inside);
    }
    paint(ui.painter(), rect.shrink(4.0), col);
    r.on_hover_text(label)
}

fn chevrons(p: &egui::Painter, r: Rect, col: Color32, down: bool) {
    let c = r.center();
    for dy in [-3.0, 2.0] {
        let y = c.y + dy;
        let (a, b) = if down { (y - 2.0, y + 2.0) } else { (y + 2.0, y - 2.0) };
        p.add(Shape::line(vec![pos2(c.x - 4.5, a), pos2(c.x, b), pos2(c.x + 4.5, a)], Stroke::new(1.4, col)));
    }
}

fn plus(p: &egui::Painter, r: Rect, col: Color32, folder: bool) {
    let st = Stroke::new(1.4, col);
    if folder {
        p.add(Shape::closed_line(vec![r.left_top() + vec2(0.0, 2.0), r.left_top() + vec2(5.0, 2.0), r.left_top() + vec2(6.5, 3.5), r.right_top() + vec2(-3.0, 3.5), r.right_bottom() + vec2(-3.0, -1.0), r.left_bottom() + vec2(0.0, -1.0)], Stroke::new(1.0, col)));
        let c = r.right_bottom() + vec2(-3.0, -3.0);
        p.line_segment([c + vec2(-3.0, 0.0), c + vec2(3.0, 0.0)], st);
        p.line_segment([c + vec2(0.0, -3.0), c + vec2(0.0, 3.0)], st);
    } else {
        let c = r.center();
        p.line_segment([c + vec2(-6.0, 0.0), c + vec2(6.0, 0.0)], st);
        p.line_segment([c + vec2(0.0, -6.0), c + vec2(0.0, 6.0)], st);
    }
}

// --------------------------------------------------------------- affichage ---

impl App {
    /// Panneau des connexions (inventaire).
    pub(crate) fn tree(&mut self, ui: &mut Ui) {
        if !self.tree.loaded {
            self.tree = TreeUi::load(&self.dd.ui_state(), &self.store);
        }
        let mut actions: Vec<TreeAction> = vec![];
        self.tree_toolbar(ui, &mut actions);
        ui.add_space(4.0);

        // état de connexion de chaque connexion d'après ses onglets
        let mut live: HashMap<Uuid, (Live, usize)> = HashMap::new();
        for t in &self.tabs {
            let Some(id) = t.conn_id() else { continue };
            let s = match t.status() {
                Status::Connected => Live::Connected,
                Status::Connecting => Live::Connecting,
                Status::Error(_) => Live::Error,
                Status::Closed(_) => continue,
            };
            let e = live.entry(id).or_insert((s, 0));
            e.0 = e.0.max(s);
            e.1 += 1;
        }

        let rows = visible_rows(&self.store, &self.tree.expanded, &self.filter);
        let dragging = egui::DragAndDrop::payload::<DragItem>(ui.ctx()).map(|p| *p);
        let mut ids: Vec<(Id, Sel)> = Vec::with_capacity(rows.len());
        let mut page = 10;
        let mut row_rects: HashMap<Uuid, Rect> = HashMap::new();
        let bg = egui::ScrollArea::vertical().id_salt("kc-tree-scroll").auto_shrink([false, false]).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            page = ((ui.clip_rect().height() / ROW_H) as usize).saturating_sub(1).max(1);
            if rows.is_empty() {
                ui.add_space(12.0);
                let msg = if self.store.connections.is_empty() && self.store.folders.is_empty() {
                    tr("Aucune connexion. « + » crée une connexion, ou importez vos sessions PuTTY / FileZilla (Importer).", "No connection yet. « + » creates one, or import your PuTTY / FileZilla sessions (Import).").to_string()
                } else {
                    tf!("Aucun résultat pour « {} ».", "No match for “{}”.", self.filter.trim())
                };
                ui.add(egui::Label::new(RichText::new(msg).size(13.0).color(theme::text_dim())).wrap());
            }
            for row in &rows {
                let r = self.tree_row(ui, row, live.get(&row_key(row.sel)).copied(), dragging, &mut actions);
                ids.push((r.id, row.sel));
                row_rects.insert(row_key(row.sel), r.rect);
            }
            // zone libre sous les lignes : dépôt à la racine, menu général, clic = plus de sélection
            let h = ui.available_height().max(ROW_H * 2.0);
            let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
            if let Some(p) = resp.dnd_release_payload::<DragItem>() {
                actions.push(TreeAction::Move(*p, None));
            }
            if dragging.is_some() && resp.contains_pointer() {
                ui.painter().rect_stroke(rect.shrink(2.0), 3.0, Stroke::new(1.5, theme::accent()), egui::StrokeKind::Inside);
                ui.painter().text(rect.center_top() + vec2(0.0, 14.0), egui::Align2::CENTER_CENTER, tr("Déposer ici : racine", "Drop here: root"), egui::FontId::proportional(12.0), theme::text_dim());
            }
            if resp.clicked() {
                self.sel = None;
            }
            resp
        });
        let bg = bg.inner;
        // menu du fond (clic droit sous les lignes)
        if bg.secondary_clicked() {
            self.tree.menu_at = Some((None, bg.interact_pointer_pos().unwrap_or(bg.rect.min)));
        }
        if let Some((None, pos)) = self.tree.menu_at {
            let open = egui::Popup::menu(&bg).id(Id::unique("kc-tree-menu-bg")).open_memory(if bg.secondary_clicked() { Some(egui::SetOpenCommand::Bool(true)) } else { None }).at_position(pos);
            let shown = open.show(|ui| {
                if ui.button(tr("Nouvelle connexion", "New connection")).clicked() {
                    actions.push(TreeAction::NewConn(None));
                    ui.close();
                }
                if ui.button(tr("Nouveau dossier", "New folder")).clicked() {
                    actions.push(TreeAction::NewFolder(None));
                    ui.close();
                }
                ui.separator();
                if ui.button(tr("Tout déplier", "Expand all")).clicked() {
                    actions.push(TreeAction::ExpandAll(true));
                    ui.close();
                }
                if ui.button(tr("Tout replier", "Collapse all")).clicked() {
                    actions.push(TreeAction::ExpandAll(false));
                    ui.close();
                }
            });
            if shown.is_none() {
                self.tree.menu_at = None;
            }
        }

        // image fantôme sous le pointeur pendant un glisser
        if let (Some(item), Some(pos)) = (dragging, ui.ctx().pointer_interact_pos()) {
            let (name, icon) = match item {
                DragItem::Conn(c) => self.store.connection(c).map(|c| (c.name.clone(), Icon::Proto(c.protocol))).unwrap_or_default_icon(),
                DragItem::Folder(f) => (self.store.folder(f).map(|f| f.name.clone()).unwrap_or_default(), Icon::Folder(false)),
            };
            let p = ui.ctx().layer_painter(egui::LayerId::new(egui::Order::Tooltip, Id::unique("kc-tree-ghost")));
            let font = egui::FontId::proportional(13.0);
            let g = p.layout_no_wrap(name, font, theme::text());
            let r = Rect::from_min_size(pos + vec2(14.0, 6.0), vec2(g.size().x + 34.0, 24.0));
            p.rect(r, 3.0, theme::card(), Stroke::new(1.0, theme::accent()), egui::StrokeKind::Inside);
            paint_icon(&p, Rect::from_min_size(r.min + vec2(6.0, 4.0), vec2(16.0, 16.0)), icon);
            p.galley(r.min + vec2(28.0, (24.0 - g.size().y) / 2.0), g, theme::text());
        }

        self.tree_keyboard(ui, &rows, &ids, page, &mut actions);
        for a in actions {
            self.apply_tree_action(a);
        }
        self.delete_modal(ui.ctx());
    }

    fn tree_toolbar(&mut self, ui: &mut Ui, actions: &mut Vec<TreeAction>) {
        ui.horizontal(|ui| {
            theme::section(ui, tr("Inventaire", "Inventory"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 2.0;
                if icon_button(ui, tr("Tout replier", "Collapse all"), |p, r, c| chevrons(p, r, c, false)).clicked() {
                    actions.push(TreeAction::ExpandAll(false));
                }
                if icon_button(ui, tr("Tout déplier", "Expand all"), |p, r, c| chevrons(p, r, c, true)).clicked() {
                    actions.push(TreeAction::ExpandAll(true));
                }
                if icon_button(ui, tr("Nouveau dossier", "New folder"), |p, r, c| plus(p, r, c, true)).clicked() {
                    actions.push(TreeAction::NewFolder(self.current_folder()));
                }
                if icon_button(ui, tr("Nouvelle connexion (Ctrl+Maj+N)", "New connection (Ctrl+Shift+N)"), |p, r, c| plus(p, r, c, false)).clicked() {
                    actions.push(TreeAction::NewConn(self.current_folder()));
                }
            });
        });
        // recherche : loupe dessinée dans le champ, croix pour vider
        let hint = tr("Rechercher (nom, hôte, protocole)", "Search (name, host, protocol)");
        let te = egui::TextEdit::singleline(&mut self.filter).hint_text(hint).desired_width(f32::INFINITY).margin(egui::Margin { left: 26, right: 24, top: 4, bottom: 4 });
        let r = ui.add(te);
        let c = pos2(r.rect.left() + 13.0, r.rect.center().y - 1.0);
        let st = Stroke::new(1.4, theme::text_dim());
        ui.painter().circle_stroke(c, 4.5, st);
        ui.painter().line_segment([c + vec2(3.3, 3.3), c + vec2(6.8, 6.8)], st);
        if !self.filter.is_empty() {
            let x = Rect::from_center_size(pos2(r.rect.right() - 12.0, r.rect.center().y), vec2(18.0, 18.0));
            let xr = ui.interact(x, Id::unique("kc-tree-clear"), Sense::click());
            xr.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, tr("Vider la recherche", "Clear search")));
            let col = if xr.hovered() { theme::text() } else { theme::text_dim() };
            let cc = x.center();
            ui.painter().line_segment([cc + vec2(-4.0, -4.0), cc + vec2(4.0, 4.0)], Stroke::new(1.4, col));
            ui.painter().line_segment([cc + vec2(4.0, -4.0), cc + vec2(-4.0, 4.0)], Stroke::new(1.4, col));
            if xr.clicked() {
                self.filter.clear();
            }
        }
        if r.has_focus() {
            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                self.filter.clear();
            }
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown)) {
                let rows = visible_rows(&self.store, &self.tree.expanded, &self.filter);
                if let Some(first) = self.sel.filter(|s| rows.iter().any(|r| r.sel == *s)).or(rows.first().map(|r| r.sel)) {
                    actions.push(TreeAction::Select(first));
                    self.tree.focus_to = Some(first);
                }
            }
        }
    }

    fn tree_row(&mut self, ui: &mut Ui, row: &Row, live: Option<(Live, usize)>, dragging: Option<DragItem>, actions: &mut Vec<TreeAction>) -> egui::Response {
        let w = ui.available_width();
        let (_, rect) = ui.allocate_space(vec2(w, ROW_H));
        let id = row_id(row.sel);
        let resp = ui.interact(rect, id, Sense::click_and_drag());
        let selected = self.sel == Some(row.sel);
        let (name, icon, tip, item) = match row.sel {
            Sel::Folder(f) => {
                let fo = self.store.folder(f);
                let name = fo.map(|f| f.name.clone()).unwrap_or_default();
                let tip = tf!("Dossier · {} connexion(s)", "Folder · {} connection(s)", row.count);
                (name, Icon::Folder(row.open), tip, DragItem::Folder(f))
            }
            Sel::Conn(c) => {
                let co = self.store.connection(c);
                let name = co.map(|c| c.name.clone()).unwrap_or_default();
                let tip = co
                    .map(|c| {
                        let user = c.username.clone().filter(|u| !u.is_empty()).map(|u| format!("{u}@")).unwrap_or_default();
                        let state = match live {
                            Some((Live::Connected, n)) => tf!("connecté ({n} onglet(s))", "connected ({n} tab(s))"),
                            Some((Live::Connecting, _)) => tr("connexion en cours", "connecting").to_string(),
                            Some((Live::Error, _)) => tr("erreur de connexion", "connection error").to_string(),
                            None => tr("non connecté", "not connected").to_string(),
                        };
                        format!("{} · {user}{}:{} · {state}", c.protocol.label(), c.host, c.port)
                    })
                    .unwrap_or_default();
                (name, Icon::Proto(co.map(|c| c.protocol).unwrap_or(Protocol::Ssh)), tip, DragItem::Conn(c))
            }
        };
        resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::TreeItem, true, selected, &name));

        // glisser-déposer : un dossier reçoit l'élément ; une connexion le range dans son propre dossier
        if resp.drag_started() {
            resp.dnd_set_drag_payload(item);
        }
        let target = match row.sel {
            Sel::Folder(f) => Some(f),
            Sel::Conn(_) => row.parent,
        };
        let drop_ok = dragging.is_some_and(|d| match d {
            DragItem::Conn(c) => self.store.connection(c).is_some_and(|c| c.folder != target),
            DragItem::Folder(f) => Some(f) != target && self.store.can_move_folder(f, target) && self.store.folder(f).is_some_and(|x| x.parent != target),
        });
        let hovering_drop = drop_ok && resp.contains_pointer();
        if let Some(p) = resp.dnd_release_payload::<DragItem>()
            && drop_ok {
                actions.push(TreeAction::Move(*p, target));
                if let Some(t) = target {
                    actions.push(TreeAction::SetExpanded(t, true));
                }
            }
        // dossier replié survolé pendant un glisser : ouverture après un court délai
        if let (true, Sel::Folder(f)) = (hovering_drop && row.has_children && !row.open, row.sel) {
            match self.tree.hover_open {
                Some((g, t)) if g == f => {
                    if t.elapsed().as_millis() >= AUTO_OPEN_MS {
                        actions.push(TreeAction::SetExpanded(f, true));
                        self.tree.hover_open = None;
                    } else {
                        ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
                    }
                }
                _ => self.tree.hover_open = Some((f, Instant::now())),
            }
        }

        // fond, sélection, survol, focus
        let p = ui.painter();
        if selected {
            p.rect_filled(rect, 0.0, theme::selected());
            p.rect_filled(Rect::from_min_size(rect.min, vec2(3.0, rect.height())), 0.0, theme::accent());
        } else if resp.hovered() && dragging.is_none() {
            p.rect_filled(rect, 0.0, theme::card());
        }
        if hovering_drop {
            p.rect_stroke(rect.shrink(1.0), 3.0, Stroke::new(1.5, theme::accent()), egui::StrokeKind::Inside);
        }
        if resp.has_focus() {
            p.rect_stroke(rect.shrink(1.0), 2.0, Stroke::new(1.0, theme::accent()), egui::StrokeKind::Inside);
        }
        // filets de niveau
        let x0 = rect.left() + 8.0;
        for d in 0..row.depth {
            let x = x0 + d as f32 * INDENT + 7.0;
            p.line_segment([pos2(x, rect.top()), pos2(x, rect.bottom())], Stroke::new(1.0, theme::bord_doux()));
        }
        let x = x0 + row.depth as f32 * INDENT;
        let chev = Rect::from_min_size(pos2(x, rect.top()), vec2(14.0, ROW_H));
        if row.has_children {
            paint_chevron(p, chev.center(), row.open, if resp.hovered() { theme::text() } else { theme::text_dim() });
        }
        let ir = Rect::from_min_size(pos2(x + 16.0, rect.center().y - 8.0), vec2(16.0, 16.0));
        paint_icon(p, ir, icon);
        if let Some((l, _)) = live {
            let col = match l {
                Live::Connected => theme::ok(),
                Live::Connecting => theme::warn(),
                Live::Error => theme::err(),
            };
            let c = ir.right_bottom() + vec2(-0.5, -0.5);
            p.circle_filled(c, 5.2, if selected { theme::selected() } else { theme::nav() });
            p.circle_filled(c, 3.8, col);
        }
        // nom (coupé à la largeur), nombre de connexions du dossier à droite
        let mut right = rect.right() - 8.0;
        if let Sel::Folder(_) = row.sel
            && row.count > 0 {
                let g = p.layout_no_wrap(row.count.to_string(), egui::FontId::proportional(12.0), theme::text_dim());
                right -= g.size().x;
                p.galley(pos2(right, rect.center().y - g.size().y / 2.0), g, theme::text_dim());
                right -= 8.0;
            }
        if let Some((Live::Connected, n)) = live
            && n > 1 {
                let g = p.layout_no_wrap(format!("×{n}"), egui::FontId::proportional(12.0), theme::ok());
                right -= g.size().x;
                p.galley(pos2(right, rect.center().y - g.size().y / 2.0), g, theme::ok());
                right -= 8.0;
            }
        let tx = ir.right() + 7.0;
        let g = p.layout_no_wrap(name.clone(), egui::FontId::proportional(14.0), theme::text());
        let clip = Rect::from_min_max(pos2(tx, rect.top()), pos2(right.max(tx), rect.bottom()));
        p.with_clip_rect(clip.intersect(p.clip_rect())).galley(pos2(tx, rect.center().y - g.size().y / 2.0), g, theme::text());

        // clics : chevron = plier / déplier, clic = sélection, double clic = ouvrir / propriétés
        if resp.clicked() {
            let on_chev = resp.interact_pointer_pos().is_some_and(|p| chev.expand2(vec2(2.0, 0.0)).contains(p));
            match row.sel {
                Sel::Folder(f) if on_chev && row.has_children => actions.push(TreeAction::Toggle(f)),
                _ => {}
            }
            actions.push(TreeAction::Select(row.sel));
            resp.request_focus();
        }
        if resp.double_clicked() {
            match row.sel {
                Sel::Conn(c) => actions.push(TreeAction::Open(c)),
                Sel::Folder(f) if row.has_children => actions.push(TreeAction::Toggle(f)),
                Sel::Folder(f) => actions.push(TreeAction::EditFolder(f)),
            }
        }
        if self.tree.focus_to == Some(row.sel) {
            resp.request_focus();
            resp.scroll_to_me(None);
            self.tree.focus_to = None;
        }
        if resp.secondary_clicked() {
            actions.push(TreeAction::Select(row.sel));
            self.tree.menu_at = Some((Some(row.sel), resp.interact_pointer_pos().unwrap_or(rect.left_bottom())));
        }
        self.row_menu(&resp, row, actions);
        if dragging.is_none() {
            resp.clone().on_hover_text(tip);
        }
        resp
    }

    fn row_menu(&mut self, resp: &egui::Response, row: &Row, actions: &mut Vec<TreeAction>) {
        let Some((Some(s), pos)) = self.tree.menu_at else { return };
        if s != row.sel {
            return;
        }
        let cmd = if resp.secondary_clicked() || self.tree_menu_requested(row.sel) { Some(egui::SetOpenCommand::Bool(true)) } else { None };
        let popup = egui::Popup::menu(resp).id(Id::unique(("kc-tree-menu", row_key(row.sel)))).open_memory(cmd).at_position(pos);
        let store = &self.store;
        let shown = popup.show(|ui| {
            ui.set_min_width(220.0);
            match row.sel {
                Sel::Conn(c) => {
                    if ui.add(egui::Button::new(tr("Ouvrir", "Open")).shortcut_text(tr("Entrée", "Enter"))).clicked() {
                        actions.push(TreeAction::Open(c));
                        ui.close();
                    }
                    if ui.add(egui::Button::new(tr("Modifier…", "Edit…")).shortcut_text("F2")).clicked() {
                        actions.push(TreeAction::Edit(c));
                        ui.close();
                    }
                    if ui.button(tr("Dupliquer", "Duplicate")).clicked() {
                        actions.push(TreeAction::Duplicate(c));
                        ui.close();
                    }
                    move_menu(ui, store, DragItem::Conn(c), actions);
                    ui.separator();
                    if ui.add(egui::Button::new(RichText::new(tr("Supprimer…", "Delete…")).color(theme::err())).shortcut_text(tr("Suppr", "Del"))).clicked() {
                        actions.push(TreeAction::AskDelete(row.sel));
                        ui.close();
                    }
                }
                Sel::Folder(f) => {
                    if ui.button(tr("Nouvelle connexion ici", "New connection here")).clicked() {
                        actions.push(TreeAction::NewConn(Some(f)));
                        ui.close();
                    }
                    if ui.button(tr("Nouveau sous-dossier", "New subfolder")).clicked() {
                        actions.push(TreeAction::NewFolder(Some(f)));
                        ui.close();
                    }
                    if ui.add(egui::Button::new(tr("Propriétés (identifiant, clé)…", "Properties (credential, key)…")).shortcut_text("F2")).clicked() {
                        actions.push(TreeAction::EditFolder(f));
                        ui.close();
                    }
                    if row.has_children && ui.add(egui::Button::new(if row.open { tr("Replier", "Collapse") } else { tr("Déplier", "Expand") }).shortcut_text(tr("Espace", "Space"))).clicked() {
                        actions.push(TreeAction::Toggle(f));
                        ui.close();
                    }
                    move_menu(ui, store, DragItem::Folder(f), actions);
                    ui.separator();
                    if ui.add(egui::Button::new(RichText::new(tr("Supprimer le dossier…", "Delete folder…")).color(theme::err())).shortcut_text(tr("Suppr", "Del"))).clicked() {
                        actions.push(TreeAction::AskDelete(row.sel));
                        ui.close();
                    }
                }
            }
        });
        if shown.is_none() && cmd.is_none() {
            self.tree.menu_at = None;
        }
    }

    /// Menu ouvert au clavier : position posée sans clic, ouverture forcée à la première image.
    fn tree_menu_requested(&self, sel: Sel) -> bool {
        self.tree.kb_menu == Some(sel)
    }

    fn tree_keyboard(&mut self, ui: &mut Ui, rows: &[Row], ids: &[(Id, Sel)], page: usize, actions: &mut Vec<TreeAction>) {
        self.tree.kb_menu = None;
        let focused = ui.ctx().memory(|m| m.focused());
        let Some((fid, fsel)) = focused.and_then(|f| ids.iter().find(|(i, _)| *i == f).copied()) else { return };
        ui.ctx().memory_mut(|m| m.set_focus_lock_filter(fid, egui::EventFilter { horizontal_arrows: true, vertical_arrows: true, tab: false, escape: false }));
        use egui::{Key, Modifiers as M};
        let keys = ui.input_mut(|i| {
            let mut k = vec![];
            for (key, nav) in [
                (Key::ArrowUp, Nav::Up),
                (Key::ArrowDown, Nav::Down),
                (Key::Home, Nav::Home),
                (Key::End, Nav::End),
                (Key::PageUp, Nav::PageUp),
                (Key::PageDown, Nav::PageDown),
                (Key::ArrowLeft, Nav::Left),
                (Key::ArrowRight, Nav::Right),
            ] {
                if i.consume_key(M::NONE, key) {
                    k.push(Ok(nav));
                }
            }
            for key in [Key::Enter, Key::Space, Key::F2, Key::Delete, Key::Menu] {
                if i.consume_key(M::NONE, key) {
                    k.push(Err(key));
                }
            }
            if i.consume_key(M::SHIFT, Key::F10) {
                k.push(Err(Key::Menu));
            }
            k
        });
        let row = rows.iter().find(|r| r.sel == fsel);
        for k in keys {
            match k {
                Ok(nav) => match navigate(rows, Some(fsel), nav, page) {
                    Some(NavOut::Select(s)) => {
                        actions.push(TreeAction::Select(s));
                        self.tree.focus_to = Some(s);
                    }
                    Some(NavOut::Expand(f)) => actions.push(TreeAction::SetExpanded(f, true)),
                    Some(NavOut::Collapse(f)) => actions.push(TreeAction::SetExpanded(f, false)),
                    None => {}
                },
                Err(Key::Enter) => match fsel {
                    Sel::Conn(c) => actions.push(TreeAction::Open(c)),
                    Sel::Folder(f) => actions.push(TreeAction::Toggle(f)),
                },
                Err(Key::Space) => {
                    if let Sel::Folder(f) = fsel {
                        actions.push(TreeAction::Toggle(f));
                    }
                    actions.push(TreeAction::Select(fsel));
                }
                Err(Key::F2) => match fsel {
                    Sel::Conn(c) => actions.push(TreeAction::Edit(c)),
                    Sel::Folder(f) => actions.push(TreeAction::EditFolder(f)),
                },
                Err(Key::Delete) => actions.push(TreeAction::AskDelete(fsel)),
                Err(Key::Menu) => {
                    if let Some(r) = row {
                        let rect = ui.ctx().read_response(fid).map(|r| r.rect).unwrap_or(Rect::NOTHING);
                        self.tree.menu_at = Some((Some(r.sel), rect.left_bottom() + vec2(40.0, 0.0)));
                        self.tree.kb_menu = Some(r.sel);
                        actions.push(TreeAction::Select(r.sel));
                        ui.ctx().request_repaint();
                    }
                }
                Err(_) => {}
            }
        }
    }

    /// Fenêtre de confirmation avant suppression, qui rappelle l'objet visé.
    fn delete_modal(&mut self, ctx: &egui::Context) {
        let Some(sel) = self.tree.confirm_delete else { return };
        let (title, what, detail) = match sel {
            Sel::Conn(c) => {
                let Some(c) = self.store.connection(c) else {
                    self.tree.confirm_delete = None;
                    return;
                };
                (tr("Supprimer la connexion ?", "Delete the connection?"), format!("{} ({} {}:{})", c.name, c.protocol.label(), c.host, c.port), tr("Les mots de passe enregistrés pour elle restent dans le coffre.", "Passwords saved for it stay in the vault."))
            }
            Sel::Folder(f) => {
                let Some(fo) = self.store.folder(f) else {
                    self.tree.confirm_delete = None;
                    return;
                };
                (tr("Supprimer le dossier ?", "Delete the folder?"), self.store.folder_path(Some(fo.id)), tr("Ses connexions et sous-dossiers remontent dans le dossier parent : aucune connexion n'est supprimée.", "Its connections and subfolders move up to the parent folder: no connection is deleted."))
            }
        };
        let mut close = false;
        let mut confirm = false;
        egui::Modal::new(Id::unique("kc-tree-delete")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(title);
            ui.add_space(6.0);
            ui.label(RichText::new(what).strong());
            ui.add(egui::Label::new(RichText::new(detail).color(theme::text_dim())).wrap());
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let del = ui.add(egui::Button::new(RichText::new(tr("Supprimer", "Delete")).color(Color32::WHITE)).fill(theme::danger()));
                if del.clicked() {
                    confirm = true;
                }
                let cancel = ui.button(tr("Annuler", "Cancel"));
                if cancel.clicked() || ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    close = true;
                }
                // focus par défaut sur « Annuler » : Entrée ne supprime pas par mégarde
                if !del.has_focus() && !cancel.has_focus() {
                    cancel.request_focus();
                }
            });
        });
        if confirm {
            self.tree.confirm_delete = None;
            match sel {
                Sel::Conn(c) => self.apply_tree_action(TreeAction::Delete(c)),
                Sel::Folder(f) => self.apply_tree_action(TreeAction::DeleteFolder(f)),
            }
            self.tree.focus_to = None;
        } else if close {
            self.tree.confirm_delete = None;
            self.tree.focus_to = Some(sel);
        }
    }

    /// Plie / déplie un dossier et enregistre l'état dans `ui-state.json`.
    pub(crate) fn set_expanded(&mut self, f: Uuid, open: bool) {
        let changed = if open { self.tree.expanded.insert(f) } else { self.tree.expanded.remove(&f) };
        if changed {
            self.save_tree_state();
        }
    }

    pub(crate) fn expand_all(&mut self, open: bool) {
        self.tree.expanded = if open { self.store.folders.iter().map(|f| f.id).collect() } else { HashSet::new() };
        if !open
            && let Some(Sel::Conn(c)) = self.sel
            && self.store.connection(c).is_some_and(|c| c.folder.is_some()) {
                self.sel = None;
            }
        self.save_tree_state();
    }

    pub(crate) fn save_tree_state(&mut self) {
        if let Err(e) = self.tree.save(&self.dd.ui_state()) {
            self.toast(tf!("ui-state.json : {e}", "ui-state.json: {e}"), true);
        }
    }
}

fn move_menu(ui: &mut Ui, store: &Store, item: DragItem, actions: &mut Vec<TreeAction>) {
    ui.menu_button(tr("Déplacer vers", "Move to"), |ui| {
        let current = match item {
            DragItem::Conn(c) => store.connection(c).map(|c| c.folder),
            DragItem::Folder(f) => store.folder(f).map(|f| f.parent),
        };
        egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
            for (label, dest) in move_targets(store, item) {
                // dossier actuel : texte lisible (pas de bouton grisé, gris sur fond sombre proscrit)
                if current == Some(dest) {
                    ui.label(RichText::new(tf!("{label} (actuel)", "{label} (current)")).color(theme::text_dim()));
                    continue;
                }
                if ui.button(label).clicked() {
                    actions.push(TreeAction::Move(item, dest));
                    if let Some(d) = dest {
                        actions.push(TreeAction::SetExpanded(d, true));
                    }
                    ui.close();
                }
            }
        });
    });
}

fn row_key(s: Sel) -> Uuid {
    match s {
        Sel::Folder(u) | Sel::Conn(u) => u,
    }
}

trait DefaultIcon {
    fn unwrap_or_default_icon(self) -> (String, Icon);
}

impl DefaultIcon for Option<(String, Icon)> {
    fn unwrap_or_default_icon(self) -> (String, Icon) {
        self.unwrap_or((String::new(), Icon::Proto(Protocol::Ssh)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kconnect_core::model::Connection;

    fn store() -> (Store, Uuid, Uuid, Uuid) {
        let mut s = Store::default();
        let prod = s.ensure_folder_path(None, &["prod".into()]).unwrap();
        let linux = s.ensure_folder_path(None, &["prod".into(), "linux".into()]).unwrap();
        let lab = s.ensure_folder_path(None, &["lab".into()]).unwrap();
        let mut a = Connection::new("web01", Protocol::Ssh, "192.0.2.10");
        a.folder = Some(linux);
        let mut b = Connection::new("dc01", Protocol::Rdp, "192.0.2.20");
        b.folder = Some(prod);
        let c = Connection::new("switch", Protocol::Telnet, "192.0.2.30");
        s.connections.extend([a, b, c]);
        (s, prod, linux, lab)
    }

    fn names(s: &Store, rows: &[Row]) -> Vec<String> {
        rows.iter()
            .map(|r| match r.sel {
                Sel::Folder(f) => format!("{}{}/", "  ".repeat(r.depth), s.folder(f).unwrap().name),
                Sel::Conn(c) => format!("{}{}", "  ".repeat(r.depth), s.connection(c).unwrap().name),
            })
            .collect()
    }

    #[test]
    fn lignes_visibles_et_depliage() {
        let (s, prod, linux, _) = store();
        let rows = visible_rows(&s, &HashSet::new(), "");
        assert_eq!(names(&s, &rows), ["lab/", "prod/", "switch"]);
        assert_eq!(rows[1].count, 2, "prod contient 2 connexions (sous-dossier compris)");
        assert!(!rows[0].has_children, "lab est vide");
        let open: HashSet<Uuid> = [prod, linux].into();
        let rows = visible_rows(&s, &open, "");
        assert_eq!(names(&s, &rows), ["lab/", "prod/", "  linux/", "    web01", "  dc01", "switch"]);
        assert_eq!(rows[2].parent, Some(prod));
    }

    #[test]
    fn recherche() {
        let (s, ..) = store();
        // résultat dans un dossier replié : chemin ouvert
        let rows = visible_rows(&s, &HashSet::new(), "WEB");
        assert_eq!(names(&s, &rows), ["prod/", "  linux/", "    web01"]);
        // par hôte et par protocole
        assert_eq!(names(&s, &visible_rows(&s, &HashSet::new(), "192.0.2.30")), ["switch"]);
        assert_eq!(names(&s, &visible_rows(&s, &HashSet::new(), "rdp")), ["prod/", "  dc01"]);
        // nom de dossier : tout son contenu
        assert_eq!(names(&s, &visible_rows(&s, &HashSet::new(), "linux")), ["prod/", "  linux/", "    web01"]);
        assert!(visible_rows(&s, &HashSet::new(), "absent").is_empty());
    }

    #[test]
    fn navigation_clavier() {
        let (s, prod, linux, _) = store();
        let open: HashSet<Uuid> = [prod].into();
        let rows = visible_rows(&s, &open, "");
        // lab/, prod/, linux/ (replié), dc01, switch
        let dc = rows[3].sel;
        assert_eq!(navigate(&rows, None, Nav::Down, 5), Some(NavOut::Select(rows[0].sel)));
        assert_eq!(navigate(&rows, Some(rows[0].sel), Nav::Up, 5), Some(NavOut::Select(rows[0].sel)));
        assert_eq!(navigate(&rows, Some(rows[1].sel), Nav::Down, 5), Some(NavOut::Select(rows[2].sel)));
        assert_eq!(navigate(&rows, Some(rows[1].sel), Nav::End, 5), Some(NavOut::Select(rows[4].sel)));
        assert_eq!(navigate(&rows, Some(rows[4].sel), Nav::Home, 5), Some(NavOut::Select(rows[0].sel)));
        assert_eq!(navigate(&rows, Some(rows[0].sel), Nav::PageDown, 3), Some(NavOut::Select(rows[3].sel)));
        // droite : déplie, puis descend dans le dossier ouvert
        assert_eq!(navigate(&rows, Some(Sel::Folder(linux)), Nav::Right, 5), Some(NavOut::Expand(linux)));
        assert_eq!(navigate(&rows, Some(Sel::Folder(prod)), Nav::Right, 5), Some(NavOut::Select(Sel::Folder(linux))));
        assert_eq!(navigate(&rows, Some(rows[0].sel), Nav::Right, 5), None, "dossier vide");
        // gauche : replie, sinon remonte au parent
        assert_eq!(navigate(&rows, Some(Sel::Folder(prod)), Nav::Left, 5), Some(NavOut::Collapse(prod)));
        assert_eq!(navigate(&rows, Some(dc), Nav::Left, 5), Some(NavOut::Select(Sel::Folder(prod))));
        assert_eq!(navigate(&rows, Some(rows[4].sel), Nav::Left, 5), None, "racine");
        assert_eq!(navigate(&[], None, Nav::Down, 5), None);
    }

    #[test]
    fn destinations_de_deplacement() {
        let (s, prod, linux, lab) = store();
        let t = move_targets(&s, DragItem::Folder(prod));
        let ids: Vec<Option<Uuid>> = t.iter().map(|(_, d)| *d).collect();
        assert_eq!(ids, [None, Some(lab)], "ni lui-même ni ses sous-dossiers");
        let t = move_targets(&s, DragItem::Conn(s.connections[0].id));
        assert_eq!(t.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(), ["(racine)", "lab", "prod", "prod/linux"]);
        assert!(t.iter().any(|(_, d)| *d == Some(linux)));
    }

    #[test]
    fn etat_deplie_enregistre_a_part() {
        let (s, prod, linux, lab) = store();
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("ui-state.json");
        // pas de fichier (mise à jour depuis 0.2.5) : premier niveau déplié, comme avant
        let t = TreeUi::load(&p, &s);
        assert_eq!(t.expanded, [prod, lab].into());
        let mut t = t;
        t.expanded = [linux].into();
        std::fs::write(&p, br#"{"autre":1}"#).unwrap();
        t.save(&p).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(v["autre"], 1, "autres clés gardées");
        assert_eq!(TreeUi::load(&p, &s).expanded, [linux].into());
        // tout replié : relu replié (pas de retour au défaut)
        t.expanded.clear();
        t.save(&p).unwrap();
        assert!(TreeUi::load(&p, &s).expanded.is_empty());
    }
}
