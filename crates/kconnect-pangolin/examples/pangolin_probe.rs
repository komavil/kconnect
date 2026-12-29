//! Sonde : connexion Pangolin réelle, puis requête HTTP vers une ressource privée par une
//! redirection locale. Identifiants par variables d'environnement (jamais en dur) :
//!   KC_PANGOLIN_URL=https://pangolin.example.org KC_OLM_ID=… KC_OLM_SECRET=… KC_TARGET=ip:port \
//!   cargo run -p kconnect-pangolin --example pangolin_probe

use std::time::{Duration, Instant};

use kconnect_pangolin::{PangolinConfig, PangolinEvent, spawn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).try_init();
    let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("variable {k} manquante"));
    let t0 = Instant::now();
    let mut h = spawn(PangolinConfig {
        endpoint: env("KC_PANGOLIN_URL"),
        olm_id: env("KC_OLM_ID"),
        secret: zeroize::Zeroizing::new(env("KC_OLM_SECRET")),
        org_id: std::env::var("KC_ORG_ID").unwrap_or_default(),
        tun: std::env::var("KC_TUN").ok(),
    });
    let target: std::net::SocketAddrV4 = env("KC_TARGET").parse().expect("KC_TARGET = ip:port");
    let (mut connected, mut up) = (false, false);
    while !(connected && up) {
        let e = tokio::time::timeout(Duration::from_secs(60), h.events.recv()).await.expect("délai dépassé").expect("session fermée");
        println!("[{:>5} ms] {e:?}", t0.elapsed().as_millis());
        match e {
            PangolinEvent::Connected { .. } => connected = true,
            PangolinEvent::SiteUp(_) => up = true,
            PangolinEvent::Error(_) | PangolinEvent::Closed(_) => std::process::exit(1),
            _ => {}
        }
    }
    let local = h.forward("127.0.0.1:0".parse().unwrap(), target).await.unwrap();
    println!("[{:>5} ms] redirection {local} -> {target}", t0.elapsed().as_millis());
    let mut s = tokio::net::TcpStream::connect(local).await.unwrap();
    s.write_all(format!("GET / HTTP/1.0\r\nHost: {target}\r\nUser-Agent: kconnect-probe\r\n\r\n").as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut resp)).await.expect("pas de réponse").unwrap();
    let head = String::from_utf8_lossy(&resp);
    println!("[{:>5} ms] {} octets reçus ; {}", t0.elapsed().as_millis(), resp.len(), head.lines().next().unwrap_or("(vide)"));
    h.close();
    std::process::exit(if head.starts_with("HTTP/") { 0 } else { 2 });
}
