//! Fonction `vaapi` : réécriture des SPS pour la faible latence (pur Rust, vérifiable partout) et
//! repli sur le décodeur logiciel quand aucun nœud de rendu VA-API n'est accessible.
//! Lancement : `cargo test -p kconnect-rdp --features vaapi --test vaapi` (voir scripts/vaapi-env.sh).
#![cfg(all(target_os = "linux", feature = "vaapi"))]

use std::io::Cursor;

use cros_codecs::codec::h264::parser::{Nalu, NaluType, Parser};
use ironrdp_egfx::decode::H264Decoder;
use kconnect_rdp::h264::RustH264;
use kconnect_rdp::vaapi::{flux_faible_latence, sps_faible_latence};
use less_avc::BitDepth;
use less_avc::ycbcr_image::{DataPlane, Planes, YCbCrImage};

fn encode(w: usize, h: usize, y: &[u8], u: &[u8], v: &[u8]) -> Vec<u8> {
    let img = YCbCrImage {
        planes: Planes::YCbCr((
            DataPlane { data: y, stride: w, bit_depth: BitDepth::Depth8 },
            DataPlane { data: u, stride: w / 2, bit_depth: BitDepth::Depth8 },
            DataPlane { data: v, stride: w / 2, bit_depth: BitDepth::Depth8 },
        )),
        width: w as u32,
        height: h as u32,
    };
    let mut out = Vec::new();
    let mut wr = less_avc::H264Writer::new(&mut out).unwrap();
    wr.write(&img).unwrap();
    drop(wr);
    out
}

#[test]
fn sps_reecrit_sans_reordonnancement_et_image_identique() {
    let (w, h) = (64usize, 48usize);
    let y: Vec<u8> = (0..w * h).map(|i| ((i % w) * 3 + (i / w) * 2) as u8).collect();
    let u: Vec<u8> = (0..w * h / 4).map(|i| (100 + i % 50) as u8).collect();
    let v: Vec<u8> = (0..w * h / 4).map(|i| (150 - i % 40) as u8).collect();
    let stream = encode(w, h, &y, &u, &v);

    // le SPS d'origine n'annonce pas de restriction : cros-codecs retarderait la sortie
    let mut cur = Cursor::new(&stream[..]);
    let mut p = Parser::default();
    let mut avant = None;
    while let Ok(n) = Nalu::next(&mut cur) {
        if n.header.type_ == NaluType::Sps {
            let s = p.parse_sps(&n).unwrap();
            avant = Some((s.vui_parameters_present_flag && s.vui_parameters.bitstream_restriction_flag, s.max_num_order_frames(), s.max_dpb_frames()));
        }
    }
    let (restr, order, dpb) = avant.expect("SPS présent");
    assert!(!restr && order as usize == dpb && dpb > 0, "{avant:?}");

    let low = flux_faible_latence(&stream);
    assert_ne!(low, stream);
    let mut cur = Cursor::new(&low[..]);
    let mut p = Parser::default();
    let mut vu = false;
    while let Ok(n) = Nalu::next(&mut cur) {
        if n.header.type_ == NaluType::Sps {
            let s = p.parse_sps(&n).unwrap();
            assert!(s.vui_parameters_present_flag && s.vui_parameters.bitstream_restriction_flag);
            assert_eq!(s.vui_parameters.max_num_reorder_frames, 0);
            assert_eq!(s.max_num_order_frames(), 0);
            assert_eq!((s.width(), s.height()), (w as u32, h as u32));
            vu = true;
        }
    }
    assert!(vu);
    // un SPS déjà conforme n'est pas retouché
    let next = low[4..].windows(4).position(|w| w == [0, 0, 0, 1]).map(|i| i + 4).unwrap_or(low.len());
    let sps_low = low[..next].to_vec();
    assert_eq!(sps_low[4] & 0x1f, 7, "le flux commence par le SPS");
    assert!(sps_faible_latence(&sps_low).is_none());

    // même image décodée (décodeur logiciel indépendant) avec le flux réécrit
    let a = RustH264::new().decode(&stream).unwrap();
    let b = RustH264::new().decode(&low).unwrap();
    assert_eq!((a.width(), a.height()), (b.width(), b.height()));
    assert_eq!(a.data(), b.data());
}

#[test]
fn repli_logiciel_sans_noeud_de_rendu() {
    // KCONNECT_VAAPI_DEVICE vers un nœud absent : l'ouverture échoue proprement
    unsafe { std::env::set_var("KCONNECT_VAAPI_DEVICE", "/nonexistent/renderD999") };
    let e = kconnect_rdp::vaapi::open().err().expect("VA-API ne peut pas s'ouvrir ici");
    assert!(e.contains("renderD999"), "{e}");
    let mut d = kconnect_rdp::h264_decoder();
    assert!(d.supports_yuv420());
    unsafe { std::env::remove_var("KCONNECT_VAAPI_DEVICE") };
}
