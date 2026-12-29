"""Flux réseau de kconnect (source unique de la page Ports : schémas, docs/ports.md, docs/ports.en.md, docs/ports.html
et tableau de la vue « Ports » de l'interface egui, crates/kconnect-app/src/ports_gen.rs).

Relevé dans le code (2026-12-25, revu le 2026-12-26) :
- ports par défaut : crates/kconnect-core/src/model.rs (Protocol::default_port : SSH/SFTP 22, Telnet 23, FTP et
  FTPS explicite 21, FTPS implicite 990, RDP 3389, Web 443) ; passerelle RD 443 et mandataire SOCKS5 1080 proposés
  par l'éditeur de connexion (crates/kconnect-app/src/app.rs) ; mandataire et passerelle RD absents par défaut
  (model.rs : proxy None, gateway None) ;
- FTP : crates/kconnect-net/src/files.rs (passif par défaut, model.rs FtpOptions passive: true ; actif si décoché :
  suppaftp ouvre une écoute sur l'adresse de la connexion de contrôle, port éphémère, envoi PORT/EPRT) ;
- redirections SSH : crates/kconnect-net/src/forward.rs (-L et -D écoutent sur 127.0.0.1 si l'adresse est vide,
  -R demande l'écoute au serveur) ; agent SSH : en mémoire, transmis par le canal SSH (aucune écoute) ;
- RDP : crates/kconnect-rdp/src/lib.rs (TCP seul, aucun transport UDP ; NLA CredSSP en NTLM, pas de Kerberos/KDC ;
  passerelle RD MS-TSGU par ironrdp-mstsgu en HTTPS) ;
- client Pangolin : crates/kconnect-pangolin/src/lib.rs (HTTPS + WebSocket vers le serveur, une socket UDP vers le
  relais client 21820, redirections locales et SOCKS5 local sur 127.0.0.1).
- sauvegarde de l'application : crates/kconnect-net/src/backup_dest.rs (SFTP 22 ; SMB 445 / NFS 2049 ouverts par le
  système : dossier monté ou chemin UNC).
- mise à jour (0.2.6) : crates/kconnect-app/src/update.rs (HTTPS 443 vers api.github.com, puis github.com et l'hôte
  des fichiers de GitHub pour le téléchargement ; au démarrage et toutes les 24 h seulement si l'utilisateur l'a
  autorisé, sinon au clic sur « Rechercher maintenant »).
Aucune télémétrie ; au démarrage, aucune connexion sauf la recherche de mise à jour autorisée par l'utilisateur.

Obligatoire / optionnel (tranché d'après le code) : les flux d'un type de connexion (SSH/SFTP, Telnet, FTP, FTPS,
RDP, Web) et les données FTP passives (mode par défaut) sont obligatoires pour ce type de connexion, la résolution DNS
dès qu'un nom est saisi ; tout ce qui dépend d'une option désactivée par défaut (FTP actif, mandataire, passerelle
RD, redirections, client Pangolin) est optionnel.
Adresses : exemples RFC 5737 uniquement.
"""

POSTE = {'fr': 'Poste kconnect', 'en': 'kconnect workstation'}
APPLIS = {'fr': 'Applis du poste', 'en': 'Workstation apps'}
LOCAL = {'fr': 'kconnect (127.0.0.1)', 'en': 'kconnect (127.0.0.1)'}
SSH = {'fr': 'Serveur SSH / SFTP', 'en': 'SSH / SFTP server'}
FTP = {'fr': 'Serveur FTP / FTPES / FTPS', 'en': 'FTP / FTPES / FTPS server'}
RDGW = {'fr': 'Passerelle RD', 'en': 'RD Gateway'}
GERBIL = {'fr': 'Nœud de sortie Pangolin (Gerbil)', 'en': 'Pangolin exit node (Gerbil)'}
NEWT = {'fr': 'Site Pangolin (Newt)', 'en': 'Pangolin site (Newt)'}
NAS = {'fr': 'NAS / serveur de fichiers', 'en': 'NAS / file server'}

DONNEES = {
    'id': 'kconnect',
    'name': 'kconnect',
    # icône de kconnect (packaging/kconnect.svg : trois nœuds reliés) ramenée en trait 24×24
    'icon_app': 'M8 6.5v3 M8 14.5v3 M10.1 10.7l4.6-2.9 M10.1 13.3l4.6 2.9 M8 9.5a2.5 2.5 0 110 5 2.5 2.5 0 010-5z '
                'M16.5 4.5a2 2 0 110 4 2 2 0 010-4z M16.5 15.5a2 2 0 110 4 2 2 0 010-4z',
    'intro': {
        'fr': "kconnect est un client : tous les flux partent du poste vers les serveurs, sauf le FTP actif. Rien n'écoute "
              "sur le réseau, hors redirections que vous créez (127.0.0.1 par défaut). Le port de chaque connexion se "
              "change dans l'éditeur de connexion.",
        'en': 'kconnect is a client: every flow goes from the workstation to the servers, except active FTP. Nothing '
              'listens on the network, apart from the forwards you create (127.0.0.1 by default). Each connection\'s '
              'port is set in the connection editor.',
    },
    'flows': [
        {'id': 'ssh', 'src': POSTE, 'dst': SSH, 'port': '22', 'proto': 'TCP', 'required': True},
        {'id': 'telnet', 'src': POSTE, 'dst': {'fr': 'Équipement Telnet', 'en': 'Telnet device'}, 'port': '23',
         'proto': 'TCP', 'required': True, 'note': {'fr': 'texte clair', 'en': 'clear text'}},
        {'id': 'ftp', 'src': POSTE, 'dst': FTP, 'port': '21', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'FTP et FTPES (AUTH TLS)', 'en': 'FTP and FTPES (AUTH TLS)'}},
        {'id': 'ftps', 'src': POSTE, 'dst': FTP, 'port': '990', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'FTPS implicite', 'en': 'implicit FTPS'}},
        {'id': 'ftp-pasv', 'src': POSTE, 'dst': FTP, 'port': '≥1024', 'proto': 'TCP', 'required': True,
         'note': {'fr': 'données, mode passif (défaut) : plage passive du serveur',
                  'en': 'data, passive mode (default): server passive range'}},
        {'id': 'ftp-actif', 'src': {'fr': 'Serveur FTP (port 20)', 'en': 'FTP server (port 20)'}, 'dst': POSTE,
         'port': '≥1024', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'données, mode actif (passif décoché)', 'en': 'data, active mode (passive unchecked)'}},
        {'id': 'rdp', 'src': POSTE, 'dst': {'fr': 'Serveur RDP', 'en': 'RDP server'}, 'port': '3389', 'proto': 'TCP',
         'required': True},
        {'id': 'rdgw', 'src': POSTE, 'dst': RDGW, 'port': '443', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'MS-TSGU sur HTTPS', 'en': 'MS-TSGU over HTTPS'}},
        {'id': 'rdgw-srv', 'src': RDGW, 'dst': {'fr': 'Serveur RDP interne', 'en': 'Internal RDP server'},
         'port': '3389', 'proto': 'TCP', 'required': False},
        {'id': 'web', 'src': POSTE, 'dst': {'fr': 'Site web', 'en': 'Web site'}, 'port': '443 (80)', 'proto': 'TCP',
         'required': True, 'note': {'fr': 'onglet Web', 'en': 'Web tab'}},
        {'id': 'proxy', 'src': POSTE, 'dst': {'fr': 'Mandataire SOCKS4/5 ou HTTP', 'en': 'SOCKS4/5 or HTTP proxy'},
         'port': '1080', 'proto': 'TCP', 'required': False},
        {'id': 'proxy-cible', 'src': {'fr': 'Mandataire', 'en': 'Proxy'}, 'dst': {'fr': 'Serveur cible', 'en': 'Target server'},
         'port': '<port>', 'proto': 'TCP', 'required': False},
        {'id': 'fwd-local', 'src': APPLIS, 'dst': LOCAL, 'port': '<port>', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'redirection -L, SOCKS5 -D', 'en': 'forward -L, SOCKS5 -D'}},
        {'id': 'fwd-dest', 'src': {'fr': 'Rebond SSH', 'en': 'SSH jump host'},
         'dst': {'fr': 'Service interne', 'en': 'Internal service'}, 'port': '<port>', 'proto': 'TCP',
         'required': False, 'note': {'fr': 'sortie des tunnels -L / -D', 'en': 'exit of the -L / -D tunnels'}},
        {'id': 'fwd-remote', 'src': POSTE, 'dst': {'fr': 'Service du poste / LAN', 'en': 'Workstation / LAN service'},
         'port': '<port>', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'redirection distante -R', 'en': 'remote forward -R'}},
        {'id': 'pg-api', 'src': POSTE, 'dst': {'fr': 'Serveur Pangolin', 'en': 'Pangolin server'}, 'port': '443',
         'proto': 'TCP', 'required': False, 'note': {'fr': 'HTTPS puis WebSocket', 'en': 'HTTPS then WebSocket'}},
        {'id': 'pg-udp', 'src': POSTE, 'dst': GERBIL, 'port': '21820', 'proto': 'UDP', 'required': False,
         'note': {'fr': 'WireGuard client', 'en': 'client WireGuard'}},
        {'id': 'pg-local', 'src': {'fr': 'Connexions kconnect / applis du poste', 'en': 'kconnect connections / workstation apps'},
         'dst': LOCAL, 'port': '<port>', 'proto': 'TCP', 'required': False,
         'note': {'fr': 'redirections et SOCKS5 du client Pangolin', 'en': 'Pangolin client forwards and SOCKS5'}},
        {'id': 'pg-site', 'src': NEWT, 'dst': GERBIL, 'port': '51820', 'proto': 'UDP', 'required': False,
         'note': {'fr': 'côté Pangolin, hors kconnect', 'en': 'Pangolin side, outside kconnect'}},
        {'id': 'pg-res', 'src': NEWT, 'dst': {'fr': 'Ressource privée', 'en': 'Private resource'}, 'port': '<port>',
         'proto': 'TCP', 'required': False,
         'note': {'fr': 'côté Pangolin, hors kconnect', 'en': 'Pangolin side, outside kconnect'}},
        {'id': 'bk-smb', 'src': POSTE, 'dst': NAS, 'port': '445', 'proto': 'TCP', 'required': False,
         'note': {'fr': "sauvegarde de l'application, SMB 2/3 (partage ouvert par le système)",
                  'en': 'application backup, SMB 2/3 (share opened by the system)'}},
        {'id': 'bk-nfs', 'src': POSTE, 'dst': NAS, 'port': '2049', 'proto': 'TCP', 'required': False,
         'note': {'fr': "sauvegarde de l'application, NFS (dossier monté par le système)",
                  'en': 'application backup, NFS (folder mounted by the system)'}},
        {'id': 'bk-sftp', 'src': POSTE, 'dst': {'fr': 'Serveur SFTP de sauvegarde', 'en': 'Backup SFTP server'},
         'port': '22', 'proto': 'TCP', 'required': False,
         'note': {'fr': "sauvegarde de l'application par SFTP", 'en': 'application backup over SFTP'}},
        {'id': 'maj', 'src': POSTE,
         'dst': {'fr': 'GitHub (api.github.com, github.com, release-assets.githubusercontent.com)',
                 'en': 'GitHub (api.github.com, github.com, release-assets.githubusercontent.com)'},
         'port': '443', 'proto': 'TCP', 'required': False, 'hors_schema': True,
         'note': {'fr': 'mise à jour : recherche si autorisée, téléchargement au clic',
                  'en': 'updates: check if allowed, download on click'}},
        {'id': 'dns', 'src': POSTE, 'dst': {'fr': 'Serveur DNS du système', 'en': 'System DNS server'}, 'port': '53',
         'proto': 'TCP+UDP', 'required': True, 'hors_schema': True,
         'note': {'fr': 'dès qu\'un nom est saisi', 'en': 'as soon as a name is used'}},
    ],
    'notes': [
        {'fr': "Un flux obligatoire ne sert que pour le type de connexion ouvert ; aucune télémétrie ; au démarrage, "
               "seule la recherche de mise à jour, si vous l'avez autorisée.",
         'en': 'A required flow is only used by the connection type you open; no telemetry; at startup, only the '
               'update check, if you allowed it.'},
        {'fr': "-L et -D écoutent sur 127.0.0.1 sauf adresse donnée ; 0.0.0.0 les ouvre au réseau.",
         'en': '-L and -D listen on 127.0.0.1 unless an address is given; 0.0.0.0 opens them to the network.'},
        {'fr': "RDP : TCP seul (aucun UDP), NLA en NTLM : aucun accès Kerberos (88).",
         'en': 'RDP: TCP only (no UDP), NLA with NTLM: no Kerberos (88) access.'},
        {'fr': "Sauvegarde .kbak : sortante seulement ; une sauvegarde planifiée refuse une clé d'hôte SFTP inconnue.",
         'en': 'Application backup (.kbak): outbound only; a scheduled backup refuses an unknown SFTP host key.'},
    ],
    'deployments': [
        {'id': 'direct', 'title': {'fr': 'Connexion directe', 'en': 'Direct connection'},
         'desc': {'fr': 'Chaque onglet ouvre sa connexion vers le serveur ; seul le FTP actif revient vers le poste.',
                  'en': 'Each tab opens its own connection to the server; only active FTP comes back.'},
         'nodes': [
             {'id': 'poste', 'col': 0, 'row': 0, 'rows': 12, 'icon': 'self', 'label': POSTE,
              'sub': ['Linux / Windows', '192.0.2.50']},
             {'id': 'ssh', 'col': 1, 'row': 0, 'rows': 2, 'icon': 'linux', 'label': SSH, 'sub': ['198.51.100.10']},
             {'id': 'telnet', 'col': 1, 'row': 2, 'rows': 2, 'icon': 'reseau',
              'label': {'fr': 'Équipement Telnet', 'en': 'Telnet device'}, 'sub': ['198.51.100.11']},
             {'id': 'ftp', 'col': 1, 'row': 4, 'rows': 4, 'icon': 'stockage', 'label': FTP, 'sub': ['198.51.100.12']},
             {'id': 'rdp', 'col': 1, 'row': 8, 'rows': 2, 'icon': 'serveur',
              'label': {'fr': 'Serveur RDP', 'en': 'RDP server'}, 'sub': ['198.51.100.13']},
             {'id': 'web', 'col': 1, 'row': 10, 'rows': 2, 'icon': 'internet',
              'label': {'fr': 'Site web', 'en': 'Web site'}, 'sub': ['https://198.51.100.14']},
         ],
         'links': [
             {'from': 'poste', 'to': 'ssh', 'port': '22', 'proto': 'tcp', 'flow': 'ssh'},
             {'from': 'poste', 'to': 'telnet', 'port': '23', 'proto': 'tcp', 'flow': 'telnet'},
             {'from': 'poste', 'to': 'ftp', 'port': '21', 'proto': 'tcp', 'flow': 'ftp'},
             {'from': 'poste', 'to': 'ftp', 'port': '990', 'proto': 'tcp', 'flow': 'ftps'},
             {'from': 'poste', 'to': 'ftp', 'port': '≥1024', 'proto': 'tcp', 'flow': 'ftp-pasv'},
             {'from': 'ftp', 'to': 'poste', 'port': '≥1024', 'proto': 'tcp', 'flow': 'ftp-actif'},
             {'from': 'poste', 'to': 'rdp', 'port': '3389', 'proto': 'tcp', 'flow': 'rdp'},
             {'from': 'poste', 'to': 'web', 'port': '443', 'proto': 'tcp', 'flow': 'web'},
         ]},
        {'id': 'relais', 'title': {'fr': 'Mandataire, passerelle RD, redirections SSH', 'en': 'Proxy, RD Gateway, SSH forwards'},
         'desc': {'fr': 'Accès à un réseau interne par rebond SSH (-L, -D, -R), mandataire SOCKS/HTTP ou passerelle RD.',
                  'en': 'Reaching an internal network through an SSH jump host (-L, -D, -R), a SOCKS/HTTP proxy or an RD Gateway.'},
         'nodes': [
             {'id': 'applis', 'col': 0, 'row': 0, 'rows': 4, 'icon': 'navigateur', 'label': APPLIS,
              'sub': [{'fr': 'navigateur, client SQL…', 'en': 'browser, SQL client…'}]},
             {'id': 'local', 'col': 0, 'row': 5, 'rows': 2, 'icon': 'poste',
              'label': {'fr': 'Service du poste / LAN', 'en': 'Workstation / LAN service'},
              'sub': [{'fr': 'cible d\'un -R', 'en': 'target of a -R'}]},
             {'id': 'kc', 'col': 1, 'row': 0, 'rows': 10, 'icon': 'self', 'label': POSTE,
              'sub': [{'fr': 'écoute 127.0.0.1', 'en': 'listens on 127.0.0.1'}, '(-L, -D)']},
             {'id': 'bastion', 'col': 2, 'row': 0, 'rows': 4, 'icon': 'linux',
              'label': {'fr': 'Rebond SSH', 'en': 'SSH jump host'}, 'sub': ['203.0.113.10']},
             {'id': 'proxy', 'col': 2, 'row': 5, 'rows': 2, 'icon': 'reseau',
              'label': {'fr': 'Mandataire SOCKS / HTTP', 'en': 'SOCKS / HTTP proxy'}, 'sub': ['203.0.113.20']},
             {'id': 'gw', 'col': 2, 'row': 8, 'rows': 2, 'icon': 'parefeu', 'label': RDGW, 'sub': ['203.0.113.30']},
             {'id': 'interne', 'col': 3, 'row': 0, 'rows': 4, 'icon': 'serveur',
              'label': {'fr': 'Service interne', 'en': 'Internal service'}, 'sub': ['192.0.2.20']},
             {'id': 'cible', 'col': 3, 'row': 5, 'rows': 2, 'icon': 'serveur',
              'label': {'fr': 'Serveur cible', 'en': 'Target server'}, 'sub': ['192.0.2.30']},
             {'id': 'rdpint', 'col': 3, 'row': 8, 'rows': 2, 'icon': 'serveur',
              'label': {'fr': 'Serveur RDP interne', 'en': 'Internal RDP server'}, 'sub': ['192.0.2.40']},
         ],
         'zones': [{'label': {'fr': 'Réseau interne', 'en': 'Internal network'}, 'nodes': ['interne', 'cible', 'rdpint']}],
         'links': [
             {'from': 'applis', 'to': 'kc', 'port': '<port>', 'proto': 'tcp', 'flow': 'fwd-local'},
             {'from': 'kc', 'to': 'local', 'port': '<port>', 'proto': 'tcp', 'flow': 'fwd-remote'},
             {'from': 'kc', 'to': 'bastion', 'port': '22', 'proto': 'tcp', 'flow': 'ssh'},
             {'from': 'kc', 'to': 'proxy', 'port': '1080', 'proto': 'tcp', 'flow': 'proxy'},
             {'from': 'kc', 'to': 'gw', 'port': '443', 'proto': 'tcp', 'flow': 'rdgw'},
             {'from': 'bastion', 'to': 'interne', 'port': '<port>', 'proto': 'tcp', 'flow': 'fwd-dest'},
             {'from': 'proxy', 'to': 'cible', 'port': '<port>', 'proto': 'tcp', 'flow': 'proxy-cible'},
             {'from': 'gw', 'to': 'rdpint', 'port': '3389', 'proto': 'tcp', 'flow': 'rdgw-srv'},
         ]},
        {'id': 'pangolin', 'title': {'fr': 'Client Pangolin intégré', 'en': 'Built-in Pangolin client'},
         'desc': {'fr': 'Sans droits administrateur : WireGuard en espace utilisateur, ressources sur 127.0.0.1.',
                  'en': 'No administrator rights: user-space WireGuard, resources on 127.0.0.1.'},
         'nodes': [
             {'id': 'applis', 'col': 0, 'row': 0, 'rows': 3, 'icon': 'navigateur',
              'label': {'fr': 'Connexions kconnect', 'en': 'kconnect connections'},
              'sub': [{'fr': 'et applis du poste', 'en': 'and workstation apps'}]},
             {'id': 'kc', 'col': 1, 'row': 0, 'rows': 6, 'icon': 'self',
              'label': {'fr': 'Client Pangolin', 'en': 'Pangolin client'},
              'sub': [{'fr': 'dans kconnect', 'en': 'inside kconnect'}, {'fr': 'écoute 127.0.0.1', 'en': 'listens on 127.0.0.1'}]},
             {'id': 'pg', 'col': 2, 'row': 0, 'rows': 2, 'icon': 'internet',
              'label': {'fr': 'Serveur Pangolin', 'en': 'Pangolin server'}, 'sub': ['pangolin.example.org']},
             {'id': 'gerbil', 'col': 2, 'row': 3, 'rows': 3, 'icon': 'reseau',
              'label': {'fr': 'Nœud de sortie (Gerbil)', 'en': 'Exit node (Gerbil)'}, 'sub': ['203.0.113.40']},
             {'id': 'newt', 'col': 3, 'row': 3, 'rows': 3, 'icon': 'serveur', 'label': {'fr': 'Site (Newt)', 'en': 'Site (Newt)'},
              'sub': [{'fr': 'réseau privé', 'en': 'private network'}]},
             {'id': 'res', 'col': 4, 'row': 3, 'rows': 3, 'icon': 'serveur',
              'label': {'fr': 'Ressource privée', 'en': 'Private resource'}, 'sub': ['192.0.2.60']},
         ],
         'zones': [{'label': {'fr': 'Serveur Pangolin (VPS)', 'en': 'Pangolin server (VPS)'}, 'nodes': ['pg', 'gerbil']}],
         'links': [
             {'from': 'applis', 'to': 'kc', 'port': '<port>', 'proto': 'tcp', 'flow': 'pg-local'},
             {'from': 'kc', 'to': 'pg', 'port': '443', 'proto': 'tcp', 'flow': 'pg-api'},
             {'from': 'kc', 'to': 'gerbil', 'port': '21820', 'proto': 'udp', 'flow': 'pg-udp'},
             {'from': 'newt', 'to': 'gerbil', 'port': '51820', 'proto': 'udp', 'flow': 'pg-site'},
             {'from': 'newt', 'to': 'res', 'port': '<port>', 'proto': 'tcp', 'flow': 'pg-res'},
         ]},
        {'id': 'sauvegarde', 'title': {'fr': "Sauvegarde de l'application", 'en': 'Application backup'},
         'desc': {'fr': 'Fichier .kbak chiffré déposé dans un partage SMB, un dossier NFS ou par SFTP.',
                  'en': 'Encrypted .kbak file written to an SMB share, an NFS folder or over SFTP.'},
         'nodes': [
             {'id': 'poste', 'col': 0, 'row': 0, 'rows': 6, 'icon': 'self', 'label': POSTE,
              'sub': ['192.0.2.50', {'fr': 'sauvegarde planifiée', 'en': 'scheduled backup'}]},
             {'id': 'smb', 'col': 1, 'row': 0, 'rows': 2, 'icon': 'stockage',
              'label': {'fr': 'NAS (partage SMB)', 'en': 'NAS (SMB share)'}, 'sub': ['198.51.100.20']},
             {'id': 'nfs', 'col': 1, 'row': 2, 'rows': 2, 'icon': 'stockage',
              'label': {'fr': 'NAS (export NFS)', 'en': 'NAS (NFS export)'}, 'sub': ['198.51.100.21']},
             {'id': 'sftp', 'col': 1, 'row': 4, 'rows': 2, 'icon': 'linux',
              'label': {'fr': 'Serveur SFTP', 'en': 'SFTP server'}, 'sub': ['198.51.100.22']},
         ],
         'links': [
             {'from': 'poste', 'to': 'smb', 'port': '445', 'proto': 'tcp', 'label': 'SMB 2/3', 'flow': 'bk-smb'},
             {'from': 'poste', 'to': 'nfs', 'port': '2049', 'proto': 'tcp', 'label': 'NFS', 'flow': 'bk-nfs'},
             {'from': 'poste', 'to': 'sftp', 'port': '22', 'proto': 'tcp', 'label': 'SFTP', 'flow': 'bk-sftp'},
         ]},
    ],
}
