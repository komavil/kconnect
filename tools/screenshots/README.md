# Captures du README (docs/screenshots/)

Environnement de démo entièrement fictif (compte `demo`, hôte `srv-01`, adresses RFC 5737), sans root :

1. `python3 tools/screenshots/demo.py ~/build/kconnect-demo dark en` (thème `dark` ou `light`, langue `en` ou `fr`) : comptes, fichiers d'exemple, clé SSH,
   `sshd_config` (127.0.0.1:19522), connexions et réglages de kconnect (mode portable `/opt/kconnect/kconnect-data`).
2. Copier le binaire dans `~/build/kconnect-demo/opt/kconnect/kconnect`.
3. `DEMO=~/build/kconnect-demo tools/screenshots/ns.sh /usr/sbin/sshd -D -e -f /mnt/etc/sshd_config &`
4. `Xvfb :57 -screen 0 1440x900x24 -nolisten tcp &` puis
   `DISPLAY=:57 KC_LANG=en_US.UTF-8 DEMO=… tools/screenshots/ns.sh /opt/kconnect/kconnect &`
   (`KC_LD=/opt/kconnect/lib` si la machine n'a pas `libxkbcommon-x11.so.0` / `libxcb-xkb.so.1` : les copier
   depuis la racine Debian dans `~/build/kconnect-demo/opt/kconnect/lib` ;
   (`KC_LANG` : locale du système ; la langue de l'interface vient de `settings.json`, posée par `demo.py`).
5. Fenêtre en 1440 × 900 (`xdotool search --name kconnect windowsize 1440 900`), parcours à la souris
   (`xdotool`), capture `import -display :57 -window root x.png`, compression sans perte (oxipng), largeur 1440 px.

Chaque image est relue à l'œil (aucune adresse, aucun nom du lab) avant d'entrer dans `docs/screenshots/`.
