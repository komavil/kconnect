Fixtures d'import (PuTTY, FileZilla) pour kconnect-core
========================================================

Données fictives uniquement : domaines exemple.test, adresses 192.0.2.0/24
(TEST-NET-1), mots de passe de test évidents. Formats établis par l'analyse
REA décrite dans docs/analyse-rea.md (PuTTY 0.85 / 0.83, FileZilla 3.68.1).

Règles communes attendues de l'importeur
----------------------------------------
- Le nom de session PuTTY est décodé : chaque « %XX » (hexadécimal) devient
  l'octet correspondant. Le nom décodé est le nom de l'entrée kconnect.
- « Default Settings » n'est pas une session : il est ignoré.
- Les sessions Protocol=serial sont ignorées (avec un avertissement).
- Valeurs absentes : port 22 pour ssh, 23 pour telnet ; utilisateur vide.
- Aucun mot de passe n'existe dans une session PuTTY (format sans mot de passe).
- Les mots de passe FileZilla (Pass encoding="base64") vont dans le coffre
  kconnect, jamais en clair dans la configuration.
- Un dossier vide (racine) s'écrit « / » ci-dessous.


1. putty-sessions.reg (UTF-16 LE avec BOM FF FE, fins de ligne CRLF)
   putty-sessions-utf8.reg (même contenu, UTF-8 sans BOM, CRLF)
--------------------------------------------------------------------
En-tête : « Windows Registry Editor Version 5.00 ».
Clé racine : HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\<nom encodé>.
Types : chaînes "..." (REG_SZ, « \\ » = un antislash), entiers dword:xxxxxxxx
(hexadécimal 32 bits).

Résultat attendu : 3 sessions importées, 1 ignorée (serial), Default Settings ignoré.

| Clé encodée               | Nom décodé           | Protocole | Hôte                 | Port | Utilisateur | Dossier |
|---------------------------|----------------------|-----------|----------------------|------|-------------|---------|
| web%20prod%2A01%20(test)  | web prod*01 (test)   | ssh       | web01.exemple.test   | 22   | deploy      | /       |
| bastion-tunnels           | bastion-tunnels      | ssh       | bastion.exemple.test | 2200 | admin-test  | /       |
| routeur-telnet            | routeur-telnet       | telnet    | 192.0.2.1            | 23   | operateur   | /       |
| console-serie             | (ignorée : serial)   | -         | -                    | -    | -           | -       |

Détails attendus :
- « web prod*01 (test) » : proxy HTTP (ProxyMethod=3) proxy.exemple.test:3128,
  type de terminal xterm-256color, compression activée, keepalive 60 s,
  pas de clé privée, pas de redirection.
- « bastion-tunnels » : clé privée C:\Users\test\.ssh\ed25519-v3-nopass.ppk
  (chemin Windows conservé tel quel ; l'utilisateur pourra le relier au
  fichier importé), agent forwarding activé, aucun proxy (ProxyMethod=0 ;
  ProxyHost/ProxyPort présents mais inutilisés), 4 redirections :
    L  écoute 8080            -> intranet.exemple.test:80
    L  écoute 127.0.0.1:5432  -> 192.0.2.20:5432
    R  écoute distante 2222   -> localhost:22
    D  SOCKS dynamique 1080   (valeur vide après « = »)
- « routeur-telnet » : terminal vt100.
- « console-serie » : COM1, 9600 bauds, 8 bits, 1 stop (SerialStopHalfbits=2),
  sans parité, flux XON/XOFF -> non importée.


2. putty-linux-sessions/ (format ~/.putty/sessions/<nom encodé>, une ligne
   « Clé=valeur » par paramètre, entiers en décimal, UTF-8, LF)
-------------------------------------------------------------------------

| Fichier          | Nom décodé    | Protocole | Hôte              | Port | Utilisateur | Dossier |
|------------------|---------------|-----------|-------------------|------|-------------|---------|
| srv-linux%20db   | srv-linux db  | ssh       | db01.exemple.test | 2201 | dba         | /       |
| sftp-backup      | sftp-backup   | ssh       | 192.0.2.30        | 22   | sauvegarde  | /       |

Détails attendus :
- « srv-linux db » : clé /home/test/.ssh/rsa3072-v3-pass.ppk, proxy SOCKS5
  (ProxyMethod=2) 192.0.2.50:1080, redirection L 15432 -> localhost:5432.
- « sftp-backup » : sans clé, sans proxy, sans redirection.


3. sitemanager.xml (FileZilla 3, UTF-8)
---------------------------------------
Arborescence FileZilla3/Servers/Folder*/Server. Le nom d'un dossier est le texte
direct de l'élément Folder (espaces de tête/fin retirés ; « &amp; » -> « & »).
Protocol et Logontype sont des entiers (tables dans docs/analyse-rea.md).

Résultat attendu : 6 sites importés.

| Nom             | Dossier              | Protocole (code)          | Hôte               | Port | Utilisateur | Logontype (code)        |
|-----------------|----------------------|---------------------------|--------------------|------|-------------|-------------------------|
| sftp-web01      | Production/Web & API | sftp (1)                  | web01.exemple.test | 22   | deploy      | clé (5)                 |
| ftps-explicite  | Production/Web & API | ftps explicite (4)        | ftp.exemple.test   | 21   | ftpuser     | normal (1)              |
| ftps-implicite  | Production           | ftps implicite (3)        | 192.0.2.10         | 990  | compta      | demander (2)            |
| ftp-clair       | Labo                 | ftp, TLS si dispo (0)     | 192.0.2.11         | 21   | testeur     | normal (1)              |
| sftp-interactif | Labo                 | sftp (1)                  | 192.0.2.12         | 2222 | otp-user    | interactif (3)          |
| ftp-anonyme     | /                    | ftp non sécurisé (6)      | 192.0.2.13         | 21   | (anonyme)   | anonyme (0)             |

Détails attendus :
- sftp-web01 : clé /home/test/.ssh/ed25519-v3-nopass.ppk, couleur 3,
  dossier local /home/test/www, dossier distant /var/www (RemoteDir
  « 1 0 3 var 3 www » : type serveur 1 = Unix, préfixe vide, segments
  longueur+nom), navigation synchronisée activée, commentaire conservé.
- ftps-explicite : mot de passe « MotDePasse-Test-1 » (base64
  TW90RGVQYXNzZS1UZXN0LTE=) -> coffre ; mode passif ; 2 connexions max ;
  encodage UTF-8.
- ftps-implicite : aucun mot de passe stocké, demandé à la connexion.
- ftp-clair : mot de passe « test123! » (base64 dGVzdDEyMyE=) -> coffre ;
  mode actif ; encodage personnalisé ISO-8859-1 ; contournement du proxy ;
  dossier distant /pub (« 1 0 3 pub »).
- sftp-interactif : authentification keyboard-interactive, rien dans le coffre.
- ftp-anonyme : utilisateur « anonymous » implicite, pas de mot de passe.

Cas d'erreur à couvrir par les tests (non fournis en fichier) :
- Pass encoding="crypt" (mot de passe chiffré par mot de passe maître
  FileZilla) : import du site sans mot de passe + avertissement.
- Protocol inconnu (ex. 7 = S3) : site ignoré avec avertissement.
