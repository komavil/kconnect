#!/usr/bin/env python3
"""Serveur FTP / FTPES / FTPS implicite de test (pyftpdlib), lancé sans droits root.

Usage : ftpd.py --port P --root DIR --user U --password-file F [--tls none|explicit|implicit --cert PEM]
Écrit « READY » sur la sortie standard quand il écoute sur 127.0.0.1.
Le mot de passe est lu dans un fichier pour ne pas apparaître dans la liste des processus.
"""
import argparse
import sys

from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer

ap = argparse.ArgumentParser()
ap.add_argument("--port", type=int, required=True)
ap.add_argument("--root", required=True)
ap.add_argument("--user", required=True)
ap.add_argument("--password-file", required=True)
ap.add_argument("--tls", default="none", choices=["none", "explicit", "implicit"])
ap.add_argument("--cert")
a = ap.parse_args()

auth = DummyAuthorizer()
with open(a.password_file) as f:
    auth.add_user(a.user, f.read().strip(), a.root, perm="elradfmwMT")

if a.tls == "none":
    handler = FTPHandler
else:
    from pyftpdlib.handlers import TLS_FTPHandler

    class Explicit(TLS_FTPHandler):
        certfile = a.cert
        tls_control_required = True
        tls_data_required = True

    class Implicit(TLS_FTPHandler):
        """TLS dès la connexion (port 990) ; canal de données chiffré d'office."""
        certfile = a.cert

        def handle(self):
            self.secure_connection(self.ssl_context)

        def handle_ssl_established(self):
            self._pbsz = True
            self._prot = True
            TLS_FTPHandler.handle(self)

        def flush_account(self):
            TLS_FTPHandler.flush_account(self)
            self._pbsz = True
            self._prot = True

    handler = Explicit if a.tls == "explicit" else Implicit

handler.authorizer = auth
handler.passive_ports = None
server = FTPServer(("127.0.0.1", a.port), handler)
print("READY", flush=True)
sys.stdout.flush()
server.serve_forever(handle_exit=True)
