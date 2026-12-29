#!/usr/bin/env python3
"""Génère la page Ports de kconnect à partir de tools/docs/ports_data.py :
docs/images/ports-*-{fr,en}.svg, docs/ports.md, docs/ports.en.md, docs/ports.html (composant Ports commun) et,
pour l'interface egui (pas de web), crates/kconnect-app/src/ports_gen.rs : tableau 3 colonnes en texte, notes et
texte du bouton Copier de la vue « Ports » (les schémas restent dans docs/ports.md et docs/ports.html).

Usage : python3 tools/docs/schema-ports.py
"""
import sys
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = ICI.parents[1]
sys.path.insert(0, str(ICI))
import ports_schema as ps  # noqa: E402
from ports_data import DONNEES  # noqa: E402

RUST = RACINE / 'crates' / 'kconnect-app' / 'src' / 'ports_gen.rs'


def s(t: str) -> str:
    """Littéral de chaîne Rust."""
    return '"' + t.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n') + '"'


def rust() -> str:
    # « → » absent des polices embarquées d'egui : « -> » dans l'interface (comme la liste du bouton Copier)
    o = ['// Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py : ne pas éditer.',
         '// Vue « Ports » de l\'interface (crates/kconnect-app/src/about.rs) : tableau 3 colonnes en texte ; schémas dans',
         '// docs/ports.md (lien) et docs/ports.html (page complète ouverte dans le navigateur).',
         'use crate::about::{Ligne, PortsPage};', '']
    for lang in ps.LANGS:
        t = ps.TXT[lang]
        lignes = ', '.join(
            f'Ligne {{ flux: {s(r["de"] + " -> " + r["vers"])}, port: {s(r["port"])}, proto: {s(r["proto"])}, '
            f'opt: {"true" if r["opt"] else "false"}, note: {s(r["note"])} }}' for r in ps.lignes(DONNEES, lang))
        notes = ', '.join(s(ps.T(n, lang)) for n in DONNEES.get('notes', []))
        o.append(f'pub static {lang.upper()}: PortsPage = PortsPage {{')
        o.append(f'    titre: {s(t["titre"])}, intro: {s(ps.T(DONNEES["intro"], lang))},')
        o.append(f'    flux_titre: {s(t["tableau"])}, notes_titre: {s(t["notes"])}, option: {s(t["option"])},')
        o.append(f'    copier: {s(t["copier"])}, copie_ok: {s(t["copie"])}, marques: {s(t["marques"])},')
        o.append(f'    entetes: [{s(t["flux"].replace("→", "->"))}, {s(t["port"])}, {s(t["proto"])}],')
        o.append(f'    lignes: &[{lignes}],')
        o.append(f'    notes: &[{notes}],')
        o.append(f'    copie: {s(ps.texte_copie(DONNEES, lang))},')
        o.append('};')
        o.append('')
    return '\n'.join(o)


if __name__ == '__main__':
    for p in ps.generer(DONNEES, RACINE):
        print(p.relative_to(RACINE))
    RUST.write_text(rust(), encoding='utf-8')
    print(RUST.relative_to(RACINE))
