//! Décodeur H.264 Rust : flux produit par less-avc (encodeur Rust, sans perte, I_PCM),
//! décodé par `RustH264` ; plans YUV comparés octet à octet, puis conversion RGBA.

use ironrdp_egfx::decode::H264Decoder;
use kconnect_rdp::h264::{RustH264, to_annex_b, yuv420_to_rgba};
use less_avc::ycbcr_image::{DataPlane, Planes, YCbCrImage};
use less_avc::BitDepth;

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
    out
}

#[test]
fn h264_sans_perte_yuv_et_rgba() {
    let (w, h) = (64usize, 48usize);
    let y: Vec<u8> = (0..w * h).map(|i| ((i % w) * 3 + (i / w) * 2) as u8).collect();
    let u: Vec<u8> = (0..w * h / 4).map(|i| (100 + i % 50) as u8).collect();
    let v: Vec<u8> = (0..w * h / 4).map(|i| (150 - i % 40) as u8).collect();
    let stream = encode(w, h, &y, &u, &v);
    assert!(stream.starts_with(&[0, 0, 0, 1]), "flux Annex B attendu");

    let mut d = RustH264::new();
    assert!(d.supports_yuv420());
    let f = d.decode_yuv420(&stream).expect("décodage YUV");
    assert_eq!((f.width(), f.height()), (w as u16, h as u16));
    let plane = |get: &dyn Fn(usize) -> Option<Vec<u8>>, rows: usize| (0..rows).flat_map(|r| get(r).unwrap()).collect::<Vec<u8>>();
    assert_eq!(plane(&|r| f.luma_row(r).map(|x| x[..w].to_vec()), h), y, "luminance différente");
    assert_eq!(plane(&|r| f.u_row(r).map(|x| x[..w / 2].to_vec()), h / 2), u, "Cb différent");
    assert_eq!(plane(&|r| f.v_row(r).map(|x| x[..w / 2].to_vec()), h / 2), v, "Cr différent");

    // même flux au format AVC (longueurs sur 4 octets) : converti en Annex B
    let mut avc = Vec::new();
    let mut i = 4;
    let mut starts = vec![0usize];
    while i + 4 <= stream.len() {
        if stream[i..i + 4] == [0, 0, 0, 1] {
            starts.push(i);
        }
        i += 1;
    }
    starts.push(stream.len());
    for p in starts.windows(2) {
        let nal = &stream[p[0] + 4..p[1]];
        avc.extend_from_slice(&(nal.len() as u32).to_be_bytes());
        avc.extend_from_slice(nal);
    }
    assert_eq!(to_annex_b(&avc), stream);
    let mut d2 = RustH264::new();
    let rgba = d2.decode(&avc).expect("décodage RGBA");
    let expect = yuv420_to_rgba(w, h, &y, &u, &v);
    assert_eq!(rgba.data(), &expect[..]);
}

#[test]
fn bt709_gris_et_couleurs_primaires() {
    // gris moyen : Y=128, Cb=Cr=128 -> (128,128,128)
    assert_eq!(yuv420_to_rgba(2, 2, &[128; 4], &[128], &[128]), [128, 128, 128, 255].repeat(4));
    // rouge pur BT.709 pleine échelle : Y=54, Cb=99, Cr=255
    let p = yuv420_to_rgba(2, 2, &[54; 4], &[99], &[255]);
    assert!(p[0] >= 250 && p[1] <= 6 && p[2] <= 6, "{:?}", &p[..4]);
}

fn sample() -> (usize, usize, Vec<u8>, Vec<u8>, Vec<u8>) {
    let (w, h) = (64usize, 48usize);
    let y: Vec<u8> = (0..w * h).map(|i| ((i % w) * 5 + (i / w)) as u8).collect();
    let u: Vec<u8> = (0..w * h / 4).map(|i| (90 + i % 60) as u8).collect();
    let v: Vec<u8> = (0..w * h / 4).map(|i| (170 - i % 30) as u8).collect();
    (w, h, y, u, v)
}

/// Décodeur « matériel » factice qui échoue : le repli doit redécoder la même unité en logiciel.
struct Panne;
impl H264Decoder for Panne {
    fn decode(&mut self, _: &[u8]) -> ironrdp_egfx::decode::DecoderResult<ironrdp_egfx::decode::DecodedFrame> {
        Err(ironrdp_egfx::decode::DecoderError::msg("pilote absent"))
    }
    fn decode_yuv420(&mut self, _: &[u8]) -> ironrdp_egfx::decode::DecoderResult<ironrdp_egfx::decode::Yuv420Frame> {
        Err(ironrdp_egfx::decode::DecoderError::msg("pilote absent"))
    }
    fn supports_yuv420(&self) -> bool {
        true
    }
    fn reset(&mut self) {}
    fn discard_pending(&mut self) {}
}

#[test]
fn repli_logiciel_si_le_materiel_echoue() {
    let (w, h, y, u, v) = sample();
    let stream = encode(w, h, &y, &u, &v);
    let mut d = kconnect_rdp::h264::Fallback::new(Box::new(Panne));
    assert!(d.is_hardware());
    let rgba = d.decode(&stream).expect("repli logiciel");
    assert!(!d.is_hardware(), "le décodeur matériel aurait dû être abandonné");
    assert_eq!(rgba.data(), &yuv420_to_rgba(w, h, &y, &u, &v)[..]);
}

/// Décodeur choisi par l'application (VA-API, Media Foundation ou Rust selon la plate-forme) :
/// l'image I_PCM sans perte doit ressortir identique, quel que soit le décodeur.
#[test]
fn fabrique_h264_decoder_image_exacte() {
    eprintln!("décodeur : {}", kconnect_rdp::h264_backend());
    let (w, h, y, u, v) = sample();
    let stream = encode(w, h, &y, &u, &v);
    let mut d = kconnect_rdp::h264_decoder();
    let rgba = d.decode(&stream).expect("décodage");
    assert_eq!(rgba.data(), &yuv420_to_rgba(w, h, &y, &u, &v)[..]);
}

/// Windows : Media Foundation seul, sans repli. Sous Wine (pas de D3D11 vidéo), lancer avec
/// KCONNECT_MF_D3D=0 : le décodeur H.264 de Wine (winegstreamer) passe par le même code MFT.
#[cfg(windows)]
#[test]
fn media_foundation_direct_image_exacte() {
    let mut d = match kconnect_rdp::mf::open() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Media Foundation indisponible ici, test sauté : {e}");
            return;
        }
    };
    let (w, h, y, u, v) = sample();
    let stream = encode(w, h, &y, &u, &v);
    let f = d.decode_yuv420(&stream).expect("décodage Media Foundation");
    assert_eq!((f.width(), f.height()), (w as u16, h as u16));
    let plane = |get: &dyn Fn(usize) -> Option<Vec<u8>>, rows: usize| (0..rows).flat_map(|r| get(r).unwrap()).collect::<Vec<u8>>();
    assert_eq!(plane(&|r| f.luma_row(r).map(|x| x[..w].to_vec()), h), y, "luminance différente");
    assert_eq!(plane(&|r| f.u_row(r).map(|x| x[..w / 2].to_vec()), h / 2), u, "Cb différent");
    assert_eq!(plane(&|r| f.v_row(r).map(|x| x[..w / 2].to_vec()), h / 2), v, "Cr différent");
    // deuxième unité : le décodeur reste utilisable (pas de latence d'une image)
    let f2 = d.decode_yuv420(&stream).expect("deuxième image");
    assert_eq!(f2.width(), w as u16);
    eprintln!("Media Foundation : 2 images {w}x{h} identiques octet pour octet");
}
