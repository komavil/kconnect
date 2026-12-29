#!/usr/bin/env python3
"""Recopie le logo validé (direction A, docs/logo/) vers packaging/ : kconnect.ico (ICO Windows 16 à 256 px,
variante icône), kconnect.png (256 px) et kconnect.svg (variante icône, lisible sur fond clair et sombre).
Le 16 px est redessiné dans le jeu de logos, d'où un ICO fourni plutôt que fabriqué ici. Sans dépendance.
Usage : python3 scripts/make-ico.py   (écrit le 2026-12-06, logo direction A le 2026-12-27)"""
import pathlib, shutil, struct
root = pathlib.Path(__file__).resolve().parent.parent
logo, pack = root / "docs/logo", root / "packaging"
ico = (logo / "kconnect.ico").read_bytes()
assert struct.unpack("<HH", ico[:4]) == (0, 1), "docs/logo/kconnect.ico n'est pas un ICO"
png = (logo / "png/kconnect-256.png").read_bytes()
assert png[:8] == b"\x89PNG\r\n\x1a\n" and struct.unpack(">II", png[16:24]) == (256, 256)
for src, dst in (("kconnect.ico", "kconnect.ico"), ("png/kconnect-256.png", "kconnect.png"), ("kconnect-icone.svg", "kconnect.svg")):
    shutil.copyfile(logo / src, pack / dst)
    print("packaging/" + dst, (pack / dst).stat().st_size, "octets")
