# kconnect — Ports et flux réseau

kconnect est un client : tous les flux partent du poste vers les serveurs, sauf le FTP actif. Rien n'écoute sur le réseau, hors redirections que vous créez (127.0.0.1 par défaut). Le port de chaque connexion se change dans l'éditeur de connexion.

### Connexion directe

Chaque onglet ouvre sa connexion vers le serveur ; seul le FTP actif revient vers le poste.

![Connexion directe](images/ports-direct-fr.svg)

### Mandataire, passerelle RD, redirections SSH

Accès à un réseau interne par rebond SSH (-L, -D, -R), mandataire SOCKS/HTTP ou passerelle RD.

![Mandataire, passerelle RD, redirections SSH](images/ports-relais-fr.svg)

### Client Pangolin intégré

Sans droits administrateur : WireGuard en espace utilisateur, ressources sur 127.0.0.1.

![Client Pangolin intégré](images/ports-pangolin-fr.svg)

### Sauvegarde de l'application

Fichier .kbak chiffré déposé dans un partage SMB, un dossier NFS ou par SFTP.

![Sauvegarde de l'application](images/ports-sauvegarde-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Poste kconnect → Serveur SSH / SFTP | 22 | TCP |
| Poste kconnect → Équipement Telnet — texte clair | 23 | TCP |
| Poste kconnect → Serveur FTP / FTPES / FTPS — FTP et FTPES (AUTH TLS) | 21 | TCP |
| Poste kconnect → Serveur FTP / FTPES / FTPS — FTPS implicite | 990 | TCP |
| Poste kconnect → Serveur FTP / FTPES / FTPS — données, mode passif (défaut) : plage passive du serveur | ≥1024 | TCP |
| Serveur FTP (port 20) → Poste kconnect _(optionnel)_ — données, mode actif (passif décoché) | ≥1024 | TCP |
| Poste kconnect → Serveur RDP | 3389 | TCP |
| Poste kconnect → Passerelle RD _(optionnel)_ — MS-TSGU sur HTTPS | 443 | TCP |
| Passerelle RD → Serveur RDP interne _(optionnel)_ | 3389 | TCP |
| Poste kconnect → Site web — onglet Web | 443 (80) | TCP |
| Poste kconnect → Mandataire SOCKS4/5 ou HTTP _(optionnel)_ | 1080 | TCP |
| Mandataire → Serveur cible _(optionnel)_ | <port> | TCP |
| Applis du poste → kconnect (127.0.0.1) _(optionnel)_ — redirection -L, SOCKS5 -D | <port> | TCP |
| Rebond SSH → Service interne _(optionnel)_ — sortie des tunnels -L / -D | <port> | TCP |
| Poste kconnect → Service du poste / LAN _(optionnel)_ — redirection distante -R | <port> | TCP |
| Poste kconnect → Serveur Pangolin _(optionnel)_ — HTTPS puis WebSocket | 443 | TCP |
| Poste kconnect → Nœud de sortie Pangolin (Gerbil) _(optionnel)_ — WireGuard client | 21820 | UDP |
| Connexions kconnect / applis du poste → kconnect (127.0.0.1) _(optionnel)_ — redirections et SOCKS5 du client Pangolin | <port> | TCP |
| Site Pangolin (Newt) → Nœud de sortie Pangolin (Gerbil) _(optionnel)_ — côté Pangolin, hors kconnect | 51820 | UDP |
| Site Pangolin (Newt) → Ressource privée _(optionnel)_ — côté Pangolin, hors kconnect | <port> | TCP |
| Poste kconnect → NAS / serveur de fichiers _(optionnel)_ — sauvegarde de l'application, SMB 2/3 (partage ouvert par le système) | 445 | TCP |
| Poste kconnect → NAS / serveur de fichiers _(optionnel)_ — sauvegarde de l'application, NFS (dossier monté par le système) | 2049 | TCP |
| Poste kconnect → Serveur SFTP de sauvegarde _(optionnel)_ — sauvegarde de l'application par SFTP | 22 | TCP |
| Poste kconnect → GitHub (api.github.com, github.com, release-assets.githubusercontent.com) _(optionnel)_ — mise à jour : recherche si autorisée, téléchargement au clic | 443 | TCP |
| Poste kconnect → Serveur DNS du système — dès qu'un nom est saisi | 53 | TCP+UDP |

**À savoir**

- Un flux obligatoire ne sert que pour le type de connexion ouvert ; aucune télémétrie ; au démarrage, seule la recherche de mise à jour, si vous l'avez autorisée.
- -L et -D écoutent sur 127.0.0.1 sauf adresse donnée ; 0.0.0.0 les ouvre au réseau.
- RDP : TCP seul (aucun UDP), NLA en NTLM : aucun accès Kerberos (88).
- Sauvegarde .kbak : sortante seulement ; une sauvegarde planifiée refuse une clé d'hôte SFTP inconnue.

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
