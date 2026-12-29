Fixtures PPK de test pour kconnect-core
========================================

Clés de TEST uniquement (aucune valeur de production). Ne jamais les autoriser
sur un vrai serveur.

Phrase de passe des fichiers *-pass.ppk : kconnect-test
Les fichiers *-nopass.ppk ne sont pas chiffrés (Encryption: none).

Fichiers
--------

| Fichier                         | Format | Algorithme          | Chiffrement | Dérivation de clé              |
|---------------------------------|--------|---------------------|-------------|--------------------------------|
| ed25519-v2-pass.ppk             | PPK v2 | ssh-ed25519         | aes256-cbc  | SHA-1 (schéma v2, MAC HMAC-SHA1) |
| ed25519-v3-nopass.ppk           | PPK v3 | ssh-ed25519         | none        | -                              |
| ed25519-v3-pass.ppk             | PPK v3 | ssh-ed25519         | aes256-cbc  | Argon2id (8192 Kio, 5 passes, 1 voie) |
| ecdsa-nistp256-v2-pass.ppk      | PPK v2 | ecdsa-sha2-nistp256 | aes256-cbc  | SHA-1 (schéma v2, MAC HMAC-SHA1) |
| ecdsa-nistp256-v3-nopass.ppk    | PPK v3 | ecdsa-sha2-nistp256 | none        | -                              |
| ecdsa-nistp256-v3-pass.ppk      | PPK v3 | ecdsa-sha2-nistp256 | aes256-cbc  | Argon2id (8192 Kio, 5 passes, 1 voie) |
| rsa3072-v2-pass.ppk             | PPK v2 | ssh-rsa (3072 bits) | aes256-cbc  | SHA-1 (schéma v2, MAC HMAC-SHA1) |
| rsa3072-v3-nopass.ppk           | PPK v3 | ssh-rsa (3072 bits) | none        | -                              |
| rsa3072-v3-pass.ppk             | PPK v3 | ssh-rsa (3072 bits) | aes256-cbc  | Argon2id (8192 Kio, 8 passes, 1 voie) |
| ed25519.pub                     | OpenSSH (une ligne) | ssh-ed25519 | -  | -                              |
| ecdsa-nistp256.pub              | OpenSSH (une ligne) | ecdsa-sha2-nistp256 | - | -                          |
| rsa3072.pub                     | OpenSSH (une ligne) | ssh-rsa | -      | -                              |
| *.fingerprint-sha256.txt        | empreinte attendue (format « algo bits SHA256:base64 ») |

Commentaires de clé : kconnect-test-ed25519, kconnect-test-ecdsa-nistp256,
kconnect-test-rsa3072.

Empreintes SHA-256 attendues (lues dans les *.fingerprint-sha256.txt)
---------------------------------------------------------------------

ssh-ed25519 255 SHA256:HOiSJKDBgBExBinwMlVCl/B5hzUkGKZR4ormZjrN2JA
ecdsa-sha2-nistp256 256 SHA256:rEmH6cATB7wj+NlfgeNxN+J8V5DwG3jSjkzq96a5/gM
ssh-rsa 3072 SHA256:iaCrXBJ71a4bDDuVUm+3EzWMbZnEiczqjpGbDOVuw0E

Les trois variantes (v2-pass, v3-nopass, v3-pass) d'un même algorithme
contiennent la MÊME paire de clés : la clé publique décodée de chacune doit
donner l'empreinte ci-dessus et correspondre au .pub.

Tests attendus
--------------
- lecture v2 et v3, avec et sans phrase de passe ;
- mauvaise phrase de passe -> erreur de MAC (Private-MAC), jamais de panique ;
- fichier tronqué / MAC modifié -> erreur explicite ;
- export public OpenSSH identique au contenu du .pub (au commentaire près).

Format PPK : voir docs/analyse-rea.md, section « PuTTY - format PPK ».
