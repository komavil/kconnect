//! Bout en bout du client Pangolin contre le serveur Pangolin de test local
//! (`kconnect_pangolin::test_support`). Aucun réseau extérieur.

use std::net::Ipv4Addr;
use std::time::Duration;

use kconnect_pangolin::test_support::{OLM, SECRET, start};
use kconnect_pangolin::{PangolinConfig, PangolinEvent, spawn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn olm_tunnel_complet() {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_test_writer().try_init();
    let fake = start().await;
    let seen = fake.seen.clone();

    // mauvais secret : refus net
    let mut bad = spawn(PangolinConfig { endpoint: fake.url.clone(), olm_id: OLM.into(), secret: Zeroizing::new("faux".into()), org_id: String::new(), tun: None });
    loop {
        match tokio::time::timeout(Duration::from_secs(10), bad.events.recv()).await.unwrap().unwrap() {
            PangolinEvent::Error(e) => {
                assert!(e.contains("401") && e.contains("identifiants invalides"), "{e}");
                break;
            }
            PangolinEvent::Status(_) => {}
            e => panic!("inattendu : {e:?}"),
        }
    }

    let mut h = spawn(PangolinConfig { endpoint: fake.url.clone(), olm_id: OLM.into(), secret: Zeroizing::new(SECRET.into()), org_id: String::new(), tun: None });
    let mut up = false;
    let mut connected = false;
    while !(up && connected) {
        match tokio::time::timeout(Duration::from_secs(20), h.events.recv()).await.expect("délai dépassé").unwrap() {
            PangolinEvent::Connected { tunnel_ip, .. } => {
                assert_eq!(tunnel_ip, "100.90.128.9/24");
                connected = true;
            }
            PangolinEvent::SiteUp(3) => up = true,
            PangolinEvent::Error(e) | PangolinEvent::Closed(e) => panic!("{e}"),
            _ => {}
        }
    }
    assert!(seen.lock().unwrap().registered_with_ping);
    assert_eq!(h.resolve("echo.kctest").await, Some(Ipv4Addr::new(198, 18, 0, 10)));

    // redirection locale -> écho dans le tunnel, 300 Kio aller-retour
    let local = h.forward("127.0.0.1:0".parse().unwrap(), "198.18.0.10:7".parse().unwrap()).await.unwrap();
    let mut c = tokio::net::TcpStream::connect(local).await.unwrap();
    let data: Vec<u8> = (0..300 * 1024).map(|i| (i * 7 % 251) as u8).collect();
    let (mut r, mut w) = c.split();
    let send = async {
        w.write_all(&data).await.unwrap();
    };
    let mut back = vec![0u8; data.len()];
    let recv = async {
        tokio::time::timeout(Duration::from_secs(30), r.read_exact(&mut back)).await.expect("écho incomplet").unwrap();
    };
    tokio::join!(send, recv);
    assert!(back == data, "écho différent");
    drop(c);

    // deuxième connexion sur la même redirection
    let mut c2 = tokio::net::TcpStream::connect(local).await.unwrap();
    c2.write_all(b"bonjour").await.unwrap();
    let mut b = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(10), c2.read_exact(&mut b)).await.unwrap().unwrap();
    assert_eq!(&b, b"bonjour");

    // SOCKS5 par l'alias Pangolin (comme le fait une connexion SSH « via Pangolin »)
    let socks = h.socks("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut c3 = tokio::net::TcpStream::connect(socks).await.unwrap();
    c3.write_all(&[5, 1, 0]).await.unwrap();
    let mut m = [0u8; 2];
    c3.read_exact(&mut m).await.unwrap();
    assert_eq!(m, [5, 0]);
    let name = b"echo.kctest";
    let mut req = vec![5, 1, 0, 3, name.len() as u8];
    req.extend_from_slice(name);
    req.extend_from_slice(&7u16.to_be_bytes());
    c3.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    c3.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0, "SOCKS : réponse {rep:?}");
    c3.write_all(b"via socks").await.unwrap();
    let mut b = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(10), c3.read_exact(&mut b)).await.unwrap().unwrap();
    assert_eq!(&b, b"via socks");
    h.close();
}

/// Mode TUN : à lancer dans un espace de noms réseau utilisateur (CAP_NET_ADMIN sans root) :
/// `unshare -rn sh -c 'ip link set lo up && <binaire de test> --ignored tun_noyau'`.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore]
async fn tun_noyau() {
    let fake = start().await;
    let mut h = spawn(PangolinConfig { endpoint: fake.url.clone(), olm_id: OLM.into(), secret: Zeroizing::new(SECRET.into()), org_id: String::new(), tun: Some("kctun0".into()) });
    let (mut up, mut connected) = (false, false);
    while !(up && connected) {
        match tokio::time::timeout(Duration::from_secs(20), h.events.recv()).await.expect("délai dépassé").unwrap() {
            PangolinEvent::Connected { .. } => connected = true,
            PangolinEvent::SiteUp(3) => up = true,
            PangolinEvent::Error(e) => panic!("{e}"),
            _ => {}
        }
    }
    let ip = std::process::Command::new("ip").args(["-br", "addr", "show", "kctun0"]).output().unwrap();
    assert!(String::from_utf8_lossy(&ip.stdout).contains("100.90.128.9/24"));
    let rt = std::process::Command::new("ip").args(["route", "get", "198.18.0.10"]).output().unwrap();
    assert!(String::from_utf8_lossy(&rt.stdout).contains("dev kctun0"), "{}", String::from_utf8_lossy(&rt.stdout));
    // socket ordinaire du noyau, sans passer par kconnect
    let mut c = tokio::net::TcpStream::connect("198.18.0.10:7").await.unwrap();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let (mut r, mut w) = c.split();
    let wr = async { w.write_all(&data).await.unwrap() };
    let mut got = vec![0u8; data.len()];
    let rd = async { tokio::time::timeout(Duration::from_secs(20), r.read_exact(&mut got)).await.unwrap().unwrap() };
    tokio::join!(wr, rd);
    assert_eq!(got, data);
    // SOCKS5 en mode TUN (socket noyau)
    let socks = h.socks("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut c3 = tokio::net::TcpStream::connect(socks).await.unwrap();
    c3.write_all(&[5, 1, 0]).await.unwrap();
    let mut m = [0u8; 2];
    c3.read_exact(&mut m).await.unwrap();
    c3.write_all(&[5, 1, 0, 1, 198, 18, 0, 10, 0, 7]).await.unwrap();
    let mut rep = [0u8; 10];
    c3.read_exact(&mut rep).await.unwrap();
    c3.write_all(b"tun-socks").await.unwrap();
    let mut b = [0u8; 9];
    tokio::time::timeout(Duration::from_secs(10), c3.read_exact(&mut b)).await.unwrap().unwrap();
    assert_eq!(&b, b"tun-socks");
    let _ = Ipv4Addr::LOCALHOST;
    h.close();
}
