//! Bout en bout RDP contre un serveur IronRDP local (127.0.0.1, certificat auto-signé généré
//! par openssl) : épinglage du certificat, image, clavier/souris, redimensionnement dynamique,
//! presse-papiers dans les deux sens, fermeture, passerelle RD. Aucun serveur distant.

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use ironrdp_cliprdr::pdu::{ClipboardFormat, ClipboardFormatId};
use kconnect_rdp::test_server::{COLOR, ClipboardMessage, H, Seen, ServerEvent, TlsIdentityCtx, USER, W, bitmap, push, start_server};
use kconnect_rdp::{RdpConfig, RdpEvent, RdpGatewayConfig, RdpInput, spawn};
use tokio::sync::mpsc::UnboundedReceiver;
use zeroize::Zeroizing;

fn cfg(port: u16, password: &str, store: &Path) -> RdpConfig {
    RdpConfig {
        host: "127.0.0.1".into(),
        port,
        username: USER.into(),
        password: Zeroizing::new(password.into()),
        domain: None,
        width: W,
        height: H,
        nla: false,
        clipboard: true,
        known_certs: store.to_path_buf(),
        gateway: None,
        gfx: false,
        socks: None,
    }
}

async fn next_event(rx: &mut UnboundedReceiver<RdpEvent>, pred: impl Fn(&RdpEvent) -> bool) -> RdpEvent {
    loop {
        let e = tokio::time::timeout(Duration::from_secs(15), rx.recv()).await.expect("délai dépassé").expect("canal fermé");
        if pred(&e) {
            return e;
        }
        if let RdpEvent::Error(m) | RdpEvent::Closed(m) = &e {
            panic!("session interrompue : {m}");
        }
    }
}

async fn next_seen(rx: &mut UnboundedReceiver<Seen>, pred: impl Fn(&Seen) -> bool) -> Seen {
    loop {
        let s = tokio::time::timeout(Duration::from_secs(15), rx.recv()).await.expect("délai dépassé côté serveur").unwrap();
        if pred(&s) {
            return s;
        }
    }
}

fn pixel(fb: &Mutex<kconnect_rdp::Framebuffer>, x: usize, y: usize) -> [u8; 4] {
    let f = fb.lock().unwrap();
    let i = (y * f.width as usize + x) * 4;
    [f.data[i], f.data[i + 1], f.data[i + 2], f.data[i + 3]]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rdp_session_complete() {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let pw = format!("pw-{}", std::process::id());
    let Some(mut srv) = start_server(&pw) else { return };
    let work = tempfile::tempdir().unwrap();
    let store = work.path().join("known_certs");

    // 1) certificat inconnu : refus, avec l'empreinte exacte du serveur
    let mut h = spawn(cfg(srv.port, &pw, &store));
    match next_event(&mut h.events, |e| matches!(e, RdpEvent::CertUnknown { .. })).await {
        RdpEvent::CertUnknown { host, port, fingerprint, changed } => {
            assert_eq!((host.as_str(), port), ("127.0.0.1", srv.port));
            assert_eq!(fingerprint, srv.fp);
            assert!(!changed);
        }
        _ => unreachable!(),
    }

    // 2) empreinte fausse épinglée : « changé »
    std::fs::write(&store, format!("127.0.0.1:{} sha256:00\n", srv.port)).unwrap();
    let mut h = spawn(cfg(srv.port, &pw, &store));
    match next_event(&mut h.events, |e| matches!(e, RdpEvent::CertUnknown { .. })).await {
        RdpEvent::CertUnknown { changed, .. } => assert!(changed),
        _ => unreachable!(),
    }

    // 3) empreinte acceptée : connexion
    std::fs::write(&store, format!("127.0.0.1:{} {}\n", srv.port, srv.fp)).unwrap();
    let mut h = spawn(cfg(srv.port, &pw, &store));
    assert_eq!(next_event(&mut h.events, |e| matches!(e, RdpEvent::Connected { .. })).await, RdpEvent::Connected { width: W, height: H });

    // image : le serveur peint tout l'écran d'une couleur connue
    push(&srv.upd, bitmap(W, H));
    let mut ok = false;
    for _ in 0..50 {
        next_event(&mut h.events, |e| *e == RdpEvent::Frame).await;
        let p = pixel(&h.fb, W as usize - 1, H as usize - 1);
        if p[..3].iter().zip(COLOR).all(|(a, b)| a.abs_diff(b) <= 8) {
            ok = true;
            break;
        }
    }
    assert!(ok, "pixel attendu {:?}, obtenu {:?}", COLOR, pixel(&h.fb, W as usize - 1, H as usize - 1));
    assert!(pixel(&h.fb, 0, 0)[..3].iter().zip(COLOR).all(|(a, b)| a.abs_diff(b) <= 8));

    // clavier : « a » = scancode 0x1E
    h.input.send(RdpInput::Key { scancode: 0x1E, pressed: true }).unwrap();
    h.input.send(RdpInput::Key { scancode: 0x1E, pressed: false }).unwrap();
    assert_eq!(next_seen(&mut srv.seen, |s| matches!(s, Seen::Key(..))).await, Seen::Key(0x1E, true));
    // souris
    h.input.send(RdpInput::MouseMove { x: 123, y: 45 }).unwrap();
    assert_eq!(next_seen(&mut srv.seen, |s| matches!(s, Seen::Move(..))).await, Seen::Move(123, 45));
    h.input.send(RdpInput::MouseButton { button: 0, pressed: true }).unwrap();
    h.input.send(RdpInput::MouseButton { button: 0, pressed: false }).unwrap();
    assert_eq!(next_seen(&mut srv.seen, |s| matches!(s, Seen::Button(..))).await, Seen::Button(true));

    // presse-papiers local -> serveur
    h.input.send(RdpInput::Clipboard("copié dans kconnect".into())).unwrap();
    assert_eq!(
        next_seen(&mut srv.seen, |s| matches!(s, Seen::ClientClipboard(..))).await,
        Seen::ClientClipboard("copié dans kconnect".into())
    );
    // presse-papiers serveur -> local
    let sender = srv.ev.lock().unwrap().clone().expect("canal cliprdr du serveur");
    sender
        .send(ServerEvent::Clipboard(ClipboardMessage::SendInitiateCopy(vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)])))
        .unwrap();
    assert_eq!(
        next_event(&mut h.events, |e| matches!(e, RdpEvent::ClipboardText(_))).await,
        RdpEvent::ClipboardText("texte copié sur le serveur".into())
    );

    // redimensionnement dynamique : 1024x768 demandé, le serveur l'applique
    h.input.send(RdpInput::Resize { width: 1024, height: 768 }).unwrap();
    assert_eq!(next_seen(&mut srv.seen, |s| matches!(s, Seen::Layout(..))).await, Seen::Layout(1024, 768));
    assert_eq!(
        next_event(&mut h.events, |e| matches!(e, RdpEvent::Resized { .. })).await,
        RdpEvent::Resized { width: 1024, height: 768 }
    );
    // le serveur rouvre son flux d'images après la réactivation : renvoyer jusqu'à réception
    let mut got = false;
    for _ in 0..50 {
        push(&srv.upd, bitmap(1024, 768));
        if let Ok(Some(RdpEvent::Frame)) = tokio::time::timeout(Duration::from_millis(300), h.events.recv()).await {
            got = true;
            break;
        }
    }
    assert!(got, "aucune image après redimensionnement");
    {
        let f = h.fb.lock().unwrap();
        assert_eq!((f.width, f.height, f.data.len()), (1024, 768, 1024 * 768 * 4));
    }

    // fermeture propre
    h.input.send(RdpInput::Close).unwrap();
    let e = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match h.events.recv().await {
                Some(RdpEvent::Closed(m)) => return m,
                Some(RdpEvent::Error(m)) => panic!("{m}"),
                Some(_) => {}
                None => panic!("canal fermé"),
            }
        }
    })
    .await
    .unwrap();
    assert!(e.contains("fermée"), "{e}");
    let _ = srv.quit.send(ServerEvent::Quit("fin".into()));
}

/// Passerelle RD : un faux point HTTPS (certificat auto-signé, répond 404) n'est pas une
/// passerelle. On vérifie l'épinglage du certificat de la passerelle (clé hôte:port propre)
/// puis le refus propre d'un point qui ne parle pas MS-TSGU.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passerelle_rd_certificat_puis_refus() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = (dir.path().join("gw-cert.pem"), dir.path().join("gw-key.pem"));
    let ok = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=gw.test", "-keyout"])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        return;
    }
    // faux point HTTPS : répond 404 et ferme, à chaque connexion
    let id = TlsIdentityCtx::init_from_paths(&cert, &key).unwrap();
    let acceptor = id.make_acceptor().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acc.accept(tcp).await {
                    let mut buf = [0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    let store = dir.path().join("known_certs");
    let mut c = cfg(3389, "x", &store);
    c.host = "192.0.2.1".into(); // jamais contacté directement : tout passe par la passerelle
    c.gateway = Some(RdpGatewayConfig { host: "127.0.0.1".into(), port, username: "TEST\\kctest".into(), password: Zeroizing::new("x".into()) });
    let mut h = spawn(c.clone());
    let fp = match tokio::time::timeout(Duration::from_secs(20), h.events.recv()).await.unwrap().unwrap() {
        RdpEvent::CertUnknown { host, port: p, fingerprint, changed } => {
            assert_eq!((host.as_str(), p), ("127.0.0.1", port), "l'empreinte doit viser la passerelle");
            assert!(!changed);
            fingerprint
        }
        e => panic!("attendu CertUnknown de la passerelle, obtenu {e:?}"),
    };
    kconnect_net_like_remember(&store, "127.0.0.1", port, &fp);
    let mut h = spawn(c);
    match tokio::time::timeout(Duration::from_secs(20), h.events.recv()).await.unwrap().unwrap() {
        RdpEvent::Error(m) => assert!(m.contains("passerelle RD"), "{m}"),
        e => panic!("attendu une erreur de passerelle, obtenu {e:?}"),
    }
    srv.abort();
}

fn kconnect_net_like_remember(store: &Path, host: &str, port: u16, fp: &str) {
    std::fs::write(store, format!("{host}:{port} {fp}\n")).unwrap();
}

/// xrdp réel (conteneur de la CI) : `KCONNECT_XRDP=hôte:port:utilisateur:mot_de_passe`.
/// Sans cette variable (VM de build sans Docker), le test ne fait rien.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xrdp_si_disponible() {
    let Ok(spec) = std::env::var("KCONNECT_XRDP") else {
        eprintln!("KCONNECT_XRDP absent : test xrdp ignoré");
        return;
    };
    let mut it = spec.splitn(4, ':');
    let (host, port, user, pass) = (it.next().unwrap(), it.next().unwrap().parse::<u16>().unwrap(), it.next().unwrap(), it.next().unwrap());
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("known_certs");
    let mut c = cfg(port, pass, &store);
    c.host = host.into();
    c.username = user.into();
    c.width = 1024;
    c.height = 768;
    // xrdp : certificat auto-signé -> invite, puis acceptation
    let mut h = spawn(c.clone());
    let mut connected = false;
    for _ in 0..2 {
        match next_any(&mut h.events).await {
            RdpEvent::CertUnknown { host, port, fingerprint, .. } => {
                std::fs::write(&store, format!("{host}:{port} {fingerprint}\n")).unwrap();
                h = spawn(c.clone());
            }
            RdpEvent::Connected { .. } => {
                connected = true;
                break;
            }
            e => panic!("xrdp : {e:?}"),
        }
    }
    assert!(connected, "connexion xrdp impossible");
    // le bureau xrdp envoie des images ; on attend des pixels non noirs
    let t = std::time::Instant::now();
    let mut painted = false;
    while t.elapsed() < Duration::from_secs(30) && !painted {
        if let Ok(Some(RdpEvent::Frame)) = tokio::time::timeout(Duration::from_secs(1), h.events.recv()).await {
            painted = h.fb.lock().unwrap().data.as_chunks::<4>().0.iter().any(|p| p[0] > 16 || p[1] > 16 || p[2] > 16);
        }
    }
    assert!(painted, "aucune image du bureau xrdp");
    h.input.send(RdpInput::Close).unwrap();
}

async fn next_any(rx: &mut UnboundedReceiver<RdpEvent>) -> RdpEvent {
    loop {
        let e = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await.expect("délai xrdp").expect("canal fermé");
        if e != RdpEvent::Frame {
            return e;
        }
    }
}

/// Pipeline graphique EGFX : le serveur envoie une image H.264 (AVC420, encodée sans perte par
/// less-avc), décodée par le décodeur Rust de kconnect, recomposée dans l'image de session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rdp_egfx_h264() {
    let pw = format!("pw-gfx-{}", std::process::id());
    let Some(srv) = start_server(&pw) else { return };
    let work = tempfile::tempdir().unwrap();
    let store = work.path().join("known_certs");
    std::fs::write(&store, format!("127.0.0.1:{} {}\n", srv.port, srv.fp)).unwrap();
    let mut c = cfg(srv.port, &pw, &store);
    c.gfx = true;
    let mut h = spawn(c);
    next_event(&mut h.events, |e| matches!(e, RdpEvent::Connected { .. })).await;

    // image 64x48 : gris uniforme (Y=128, Cb=Cr=128) -> RGB (128,128,128) en BT.709
    let (w, hh) = (64usize, 48usize);
    let (y, uv) = (vec![128u8; w * hh], vec![128u8; w * hh / 4]);
    let img = less_avc::ycbcr_image::YCbCrImage {
        planes: less_avc::ycbcr_image::Planes::YCbCr((
            less_avc::ycbcr_image::DataPlane { data: &y, stride: w, bit_depth: less_avc::BitDepth::Depth8 },
            less_avc::ycbcr_image::DataPlane { data: &uv, stride: w / 2, bit_depth: less_avc::BitDepth::Depth8 },
            less_avc::ycbcr_image::DataPlane { data: &uv, stride: w / 2, bit_depth: less_avc::BitDepth::Depth8 },
        )),
        width: w as u32,
        height: hh as u32,
    };
    let mut stream = Vec::new();
    less_avc::H264Writer::new(&mut stream).unwrap().write(&img).unwrap();

    assert_ne!(pixel(&h.fb, 10, 10)[..3], [128, 128, 128], "image déjà grise avant l'envoi H.264");
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        match srv.send_h264(&stream, w as u16, hh as u16) {
            Ok(()) => break,
            Err(e) if std::time::Instant::now() > deadline => panic!("EGFX : {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        while let Ok(e) = h.events.try_recv() {
            if let RdpEvent::Error(m) | RdpEvent::Closed(m) = e {
                panic!("session interrompue : {m}");
            }
        }
        let p = pixel(&h.fb, 10, 10);
        if p[..3].iter().all(|v| (127..=129).contains(v)) && pixel(&h.fb, 63, 47)[..3].iter().all(|v| (127..=129).contains(v)) {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "image H.264 non reçue : pixel (10,10) = {p:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = h.input.send(RdpInput::Close);
}

/// Redimensionnement avec EGFX : Windows n'envoie qu'un `ResetGraphics` (pas de Deactivate All).
/// Le client doit annoncer la nouvelle taille et ne plus borner la souris à l'ancienne ; sinon
/// l'image affichée et les coordonnées envoyées ne correspondent plus (souris décalée).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rdp_egfx_resize_sans_reactivation() {
    let pw = format!("pw-gfxrs-{}", std::process::id());
    let Some(mut srv) = start_server(&pw) else { return };
    let work = tempfile::tempdir().unwrap();
    let store = work.path().join("known_certs");
    std::fs::write(&store, format!("127.0.0.1:{} {}\n", srv.port, srv.fp)).unwrap();
    let mut c = cfg(srv.port, &pw, &store);
    c.gfx = true;
    let mut h = spawn(c);
    assert_eq!(next_event(&mut h.events, |e| matches!(e, RdpEvent::Connected { .. })).await, RdpEvent::Connected { width: W, height: H });

    let (nw, nh) = (W + 640, H + 320);
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        match srv.gfx_resize(nw, nh) {
            Ok(()) => break,
            Err(e) if std::time::Instant::now() > deadline => panic!("EGFX : {e}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    assert_eq!(next_event(&mut h.events, |e| matches!(e, RdpEvent::Resized { .. })).await, RdpEvent::Resized { width: nw, height: nh });
    {
        let f = h.fb.lock().unwrap();
        assert_eq!((f.width, f.height), (nw, nh), "image locale à l'ancienne taille");
    }
    // un point au-delà de l'ancienne taille arrive tel quel au serveur
    let (x, y) = (nw - 10, nh - 10);
    h.input.send(RdpInput::MouseMove { x, y }).unwrap();
    assert_eq!(next_seen(&mut srv.seen, |s| matches!(s, Seen::Move(..))).await, Seen::Move(x, y));
    let _ = h.input.send(RdpInput::Close);
}

/// Serveur de démonstration pour reproduire à l'écran (pas lancé par `cargo test`) :
/// `KC_DEMO_DIR=<dossier> cargo test -p kconnect-rdp --test rdp_e2e serveur_demo_souris -- --ignored`.
/// Écrit `port` et `fp` dans le dossier, se retaille par EGFX (`ResetGraphics` seul, comme Windows)
/// en 2400x1312, peint par EGFX une grille avec deux cibles (croix rouges en 600,300 et 2000,1100) et
/// marque chaque clic reçu d'un carré vert (journal `clics.log`). S'arrête quand le fichier `stop` existe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "démonstration manuelle"]
async fn serveur_demo_souris() {
    let dir = std::path::PathBuf::from(std::env::var("KC_DEMO_DIR").expect("KC_DEMO_DIR"));
    let pw = "demo-souris";
    let mut srv = start_server(pw).expect("openssl");
    std::fs::write(dir.join("port"), srv.port.to_string()).unwrap();
    std::fs::write(dir.join("fp"), &srv.fp).unwrap();
    let (nw, nh) = (2400u16, 1312u16);
    while srv.gfx_resize(nw, nh).is_err() {
        assert!(!dir.join("stop").exists());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut img = vec![0u8; nw as usize * nh as usize * 3];
    for y in 0..nh as usize {
        for x in 0..nw as usize {
            let grid = x % 100 == 0 || y % 100 == 0;
            let c = if grid { [150, 150, 150] } else { [235, 235, 235] };
            img[(y * nw as usize + x) * 3..][..3].copy_from_slice(&c);
        }
    }
    for (cx, cy) in [(600usize, 300usize), (2000, 1100)] {
        for d in 0..=40usize {
            for t in 0..3usize {
                for (x, y) in [(cx + d - 20, cy + t - 1), (cx + t - 1, cy + d - 20)] {
                    img[(y * nw as usize + x) * 3..][..3].copy_from_slice(&[220, 0, 0]);
                }
            }
        }
    }
    let paint = |srv: &kconnect_rdp::test_server::Srv| srv.gfx_rgb(0, 0, nw, nh, &img).expect("EGFX");
    paint(&srv);
    let mut log = String::new();
    let mut last = (0u16, 0u16);
    while !dir.join("stop").exists() {
        match tokio::time::timeout(Duration::from_millis(300), srv.seen.recv()).await {
            Ok(Some(Seen::Move(x, y))) => last = (x, y),
            Ok(Some(Seen::Button(true))) => {
                log.push_str(&format!("clic {} {}\n", last.0, last.1));
                std::fs::write(dir.join("clics.log"), &log).unwrap();
                let (x, y) = (last.0.saturating_sub(8).min(nw - 16), last.1.saturating_sub(8).min(nh - 16));
                let _ = srv.gfx_rgb(x, y, 16, 16, &[0u8, 170, 0].repeat(256));
            }
            Ok(Some(Seen::Layout(..))) => paint(&srv),
            _ => {}
        }
    }
    let _ = srv.quit.send(ServerEvent::Quit("fin".into()));
}
