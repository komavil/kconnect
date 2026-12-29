//! Export d'une clé : l'indication du champ « phrase de passe » s'affiche en entier (pas d'ellipse), en français
//! et en anglais. Un seul test dans ce binaire : la langue de l'interface est globale au processus.

use egui_kittest::Harness;
use egui_kittest::kittest::{Queryable, by};
use kconnect_core::paths::{DataDir, LanguageChoice, Settings};
use kconnect_ui::app::{App, View};

fn harness(app: App) -> Harness<'static, App> {
    Harness::builder().with_size(egui::vec2(1280.0, 800.0)).build_ui_state(|ui, app: &mut App| app.frame(ui), app)
}

/// Largeur du texte `s` dans la police du corps de l'interface.
fn text_width(h: &Harness<'static, App>, s: &str) -> f32 {
    let font = h.ctx.global_style().text_styles[&egui::TextStyle::Body].clone();
    h.ctx.fonts_mut(|f| f.layout_no_wrap(s.to_string(), font, egui::Color32::WHITE).size().x)
}

#[test]
fn indication_phrase_de_passe_export_entiere() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    // mot de passe maître éphémère, propre à ce test
    let maitre = format!("kc-export-{}", std::process::id());
    let dd = DataDir::portable(tmp.path().join("kconnect-data"));
    dd.ensure().unwrap();

    for (lang, hint, create, unlock, generate) in [
        (LanguageChoice::Fr, "phrase de passe (vide = aucune)", "Créer le coffre", "Déverrouiller", "Générer dans le coffre"),
        (LanguageChoice::En, "passphrase (empty = none)", "Create vault", "Unlock", "Generate in vault"),
    ] {
        Settings { language: lang, ..Default::default() }.save(&dd).unwrap();
        let mut h = harness(App::new(dd.clone(), rt.handle().clone()));
        h.step();
        h.state_mut().lock.password = maitre.clone();
        if h.query_by_label(create).is_some() {
            h.state_mut().lock.confirm = maitre.clone();
            h.get_by_label(create).click();
        } else {
            h.get_by_label(unlock).click();
        }
        h.step();
        h.step();
        h.state_mut().view = View::Keys;
        h.step();
        if h.state().store.keys.is_empty() {
            h.state_mut().keyf.name = "cle-export".into();
            h.get_by_label(generate).click();
            h.step();
        }
        let kid = h.state().store.keys.first().map(|k| k.id).expect("clé générée");
        h.state_mut().keyf.selected = Some(kid);
        h.step();
        h.step();

        let field = h.get(by().role(egui::accesskit::Role::PasswordInput).predicate(move |n| n.placeholder() == Some(hint)));
        let w = field.rect().width();
        // texte de l'indication + marges intérieures du champ (de chaque côté)
        let need = text_width(&h, hint) + 2.0 * h.ctx.global_style().spacing.button_padding.x;
        assert!(w >= need, "{lang:?} : champ de {w:.0} px pour une indication qui en demande {need:.0} : texte tronqué");
        // et le champ tient dans la fenêtre
        assert!(field.rect().right() <= 1280.0, "{lang:?} : champ hors de la fenêtre ({:?})", field.rect());
    }
}
