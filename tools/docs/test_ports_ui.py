"""La page Ports de l'interface (crates/kconnect-app/src/ports_gen.rs) est à jour avec tools/docs/ports_data.py.

Lancer : python3 -m pytest tools/docs/test_ports_ui.py
"""
import importlib.util
from pathlib import Path

ICI = Path(__file__).resolve().parent


def test_ports_gen_a_jour():
    spec = importlib.util.spec_from_file_location('schema_ports', ICI / 'schema-ports.py')
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.RUST.read_text(encoding='utf-8') == m.rust(), 'ports_gen.rs périmé : relancer python3 tools/docs/schema-ports.py'
