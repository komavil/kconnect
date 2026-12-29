//! Décodage H.264 matériel par VA-API (Linux, fonction `vaapi`) pour le pipeline graphique RDP.
//!
//! Brique : décodeur « sans état » H.264 de cros-codecs (ChromeOS, BSD-3 : analyse des NAL, DPB,
//! listes de références) sur cros-libva (liaisons FFI minces vers libva) ; images NV12 dans des
//! tampons GBM du nœud de rendu DRM, relues puis converties en YUV 4:2:0 planaire pour IronRDP.
//!
//! Latence : RDP attend une image par unité d'accès. cros-codecs retarde la sortie de
//! `max_num_reorder_frames` images, que l'encodeur n'annonce pas toujours (sans VUI, cros-codecs
//! prend la taille du DPB). Les SPS sont donc réécrits avant décodage avec
//! `bitstream_restriction_flag = 1` et `max_num_reorder_frames = 0` (`sps_faible_latence`) :
//! sans images B (le cas de RDP, MS-RDPEGFX), l'ordre de décodage est l'ordre d'affichage.
//!
//! Repli : si aucun nœud DRM n'est accessible ou si le pilote refuse le profil, [`open`] échoue
//! et l'appelant garde le décodeur logiciel (`h264::RustH264`).

use std::io::Cursor;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use cros_codecs::codec::h264::parser::{Nalu, NaluType, Parser, Sps};
use cros_codecs::codec::h264::synthesizer::Synthesizer;
use cros_codecs::decoder::stateless::h264::H264;
use cros_codecs::decoder::stateless::{DecodeError, StatelessDecoder, StatelessVideoDecoder};
use cros_codecs::decoder::{BlockingMode, DecodedHandle, DecoderEvent};
use cros_codecs::video_frame::gbm_video_frame::{GbmDevice, GbmUsage, GbmVideoFrame};
use cros_codecs::video_frame::VideoFrame;
use cros_codecs::{Fourcc, Resolution};
use ironrdp_egfx::decode::{DecodedFrame, DecoderError, DecoderResult, H264Decoder, Yuv420Frame};

type Dec = StatelessDecoder<H264, cros_codecs::backend::vaapi::decoder::VaapiBackend<GbmVideoFrame>>;

/// Réécrit un SPS (NAL Annex B, avec ou sans code de début) pour une sortie sans réordonnancement.
/// Renvoie `None` si ce n'est pas un SPS ou s'il est illisible (on garde alors l'original).
pub fn sps_faible_latence(nal: &[u8]) -> Option<Vec<u8>> {
    let mut cur = Cursor::new(nal);
    let n = Nalu::next(&mut cur).ok()?;
    if n.header.type_ != NaluType::Sps {
        return None;
    }
    let mut parser = Parser::default();
    let rc: &Rc<Sps> = parser.parse_sps(&n).ok()?;
    // SAFETY : `Sps` (cros-codecs =0.0.6, version épinglée) ne contient que des champs simples
    // (entiers, booléens, tableaux, `Level`, `VuiParams` et `HrdParams` eux-mêmes sans tas) :
    // la copie bit à bit est une copie complète, sans double libération possible.
    let mut sps: Sps = unsafe { std::ptr::read(Rc::as_ptr(rc)) };
    let dpb = sps.max_dpb_frames() as u32;
    let v = &mut sps.vui_parameters;
    if sps.vui_parameters_present_flag && v.bitstream_restriction_flag && v.max_num_reorder_frames == 0 {
        return None;
    }
    if !v.bitstream_restriction_flag {
        v.bitstream_restriction_flag = true;
        v.motion_vectors_over_pic_boundaries_flag = true;
        v.max_bytes_per_pic_denom = 2;
        v.max_bits_per_mb_denom = 1;
        v.log2_max_mv_length_horizontal = 15;
        v.log2_max_mv_length_vertical = 15;
        v.max_dec_frame_buffering = dpb;
    }
    v.max_num_reorder_frames = 0;
    sps.vui_parameters_present_flag = true;
    let mut out = Vec::new();
    Synthesizer::<'_, Sps, _>::synthesize(n.header.ref_idc, &sps, &mut out, true).ok()?;
    Some(out)
}

/// Découpe un flux Annex B en NAL (chacune avec son code de début de 4 octets).
fn nals(annex_b: &[u8]) -> Vec<Vec<u8>> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= annex_b.len() {
        if annex_b[i] == 0 && annex_b[i + 1] == 0 && annex_b[i + 2] == 1 {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut out = Vec::new();
    for (k, &s) in starts.iter().enumerate() {
        let mut e = starts.get(k + 1).map(|n| n - 3).unwrap_or(annex_b.len());
        while e > s && annex_b[e - 1] == 0 {
            e -= 1;
        }
        let mut v = vec![0, 0, 0, 1];
        v.extend_from_slice(&annex_b[s..e]);
        out.push(v);
    }
    out
}

/// Flux réécrit pour la faible latence (SPS remplacés, le reste inchangé).
pub fn flux_faible_latence(annex_b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(annex_b.len() + 32);
    for n in nals(annex_b) {
        match sps_faible_latence(&n) {
            Some(s) => out.extend_from_slice(&s),
            None => out.extend_from_slice(&n),
        }
    }
    out
}

/// Image décodée : largeur, hauteur, plans Y, U, V.
type Planes = (usize, usize, Vec<u8>, Vec<u8>, Vec<u8>);

enum Req {
    Decode(Vec<u8>, std::sync::mpsc::Sender<DecoderResult<Planes>>),
    Reset,
}

/// Décodeur VA-API vu par IronRDP (qui exige `Send`) : cros-codecs n'est pas `Send` (`Rc`), il vit
/// donc dans un fil dédié ; chaque unité d'accès lui est confiée et l'image revient par canal.
pub struct VaapiH264 {
    tx: std::sync::mpsc::Sender<Req>,
}

struct Worker {
    dec: Dec,
    gbm: Arc<GbmDevice>,
    ts: u64,
}

/// Nœud de rendu DRM : `KCONNECT_VAAPI_DEVICE` sinon le premier `/dev/dri/renderD*` ouvrable.
fn render_node() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("KCONNECT_VAAPI_DEVICE") {
        return Some(PathBuf::from(p));
    }
    let mut v: Vec<PathBuf> = std::fs::read_dir("/dev/dri").ok()?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("renderD"))).collect();
    v.sort();
    v.into_iter().find(|p| std::fs::OpenOptions::new().read(true).write(true).open(p).is_ok())
}

/// Ouvre le décodeur matériel ; `Err` (raison) si VA-API n'est pas utilisable ici.
/// `KCONNECT_VAAPI=0` le désactive.
pub fn open() -> Result<VaapiH264, String> {
    if std::env::var("KCONNECT_VAAPI").is_ok_and(|v| v == "0") {
        return Err(kconnect_i18n::tr("VA-API désactivé (KCONNECT_VAAPI=0)", "VA-API disabled (KCONNECT_VAAPI=0)").into());
    }
    let node = render_node().ok_or(kconnect_i18n::tr("aucun nœud /dev/dri/renderD* accessible (groupe « render » ?)", "no accessible /dev/dri/renderD* node (\"render\" group?)"))?;
    let (tx, rx) = std::sync::mpsc::channel::<Req>();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    std::thread::Builder::new()
        .name("kconnect-vaapi".into())
        .spawn(move || {
            let w = (|| -> Result<Worker, String> {
                let display = cros_codecs::libva::Display::open_drm_display(&node).map_err(|e| kconnect_i18n::tf!("libva sur {} : {e:?}", "libva on {}: {e:?}", node.display()))?;
                let gbm = GbmDevice::open(&node).map_err(|e| kconnect_i18n::tf!("GBM sur {} : {e}", "GBM on {}: {e}", node.display()))?;
                let dec = Dec::new_vaapi(display, BlockingMode::Blocking).map_err(|e| kconnect_i18n::tf!("décodeur VA-API H.264 : {e:?}", "VA-API H.264 decoder: {e:?}"))?;
                Ok(Worker { dec, gbm, ts: 0 })
            })();
            let mut w = match w {
                Ok(w) => {
                    let _ = ready_tx.send(Ok(()));
                    w
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            while let Ok(r) = rx.recv() {
                match r {
                    Req::Decode(data, reply) => {
                        let _ = reply.send(w.picture(&data));
                    }
                    Req::Reset => {
                        let _ = w.dec.flush();
                    }
                }
            }
        })
        .map_err(|e| e.to_string())?;
    ready_rx.recv().map_err(|_| kconnect_i18n::tr("fil VA-API arrêté", "VA-API thread stopped").to_string())??;
    Ok(VaapiH264 { tx })
}

impl VaapiH264 {
    fn picture(&mut self, data: &[u8]) -> DecoderResult<Planes> {
        let (rtx, rrx) = std::sync::mpsc::channel();
        self.tx.send(Req::Decode(data.to_vec(), rtx)).map_err(|_| DecoderError::msg("VA-API : fil arrêté"))?;
        rrx.recv().map_err(|_| DecoderError::msg("VA-API : fil arrêté"))?
    }
}

impl Worker {
    fn picture(&mut self, data: &[u8]) -> DecoderResult<Planes> {
        let stream = flux_faible_latence(&crate::h264::to_annex_b(data));
        self.ts += 1;
        let ts = self.ts;
        let mut done: Option<Planes> = None;
        let mut off = 0;
        let mut guard = 0;
        while off < stream.len() {
            guard += 1;
            if guard > 10_000 {
                return Err(DecoderError::msg("VA-API : le décodeur n'avance plus"));
            }
            let gbm = self.gbm.clone();
            let res = self.dec.stream_info().map(|i| (i.coded_resolution, i.display_resolution));
            let mut alloc = move || {
                let (coded, disp) = res?;
                gbm.clone().new_frame(Fourcc::from(b"NV12"), disp, coded, GbmUsage::Decode).ok()
            };
            match self.dec.decode(ts, &stream[off..], &mut alloc) {
                Ok(n) => off += n.max(1),
                Err(DecodeError::CheckEvents) | Err(DecodeError::NotEnoughOutputBuffers(_)) => {
                    if !self.events(&mut done)? {
                        return Err(DecoderError::msg("VA-API : plus de tampons de sortie"));
                    }
                }
                Err(e) => return Err(DecoderError::msg(format!("VA-API : {e}"))),
            }
        }
        self.events(&mut done)?;
        done.ok_or_else(|| DecoderError::msg("VA-API : aucune image pour cette unité d'accès"))
    }

    /// Traite les événements en attente ; `true` si au moins un a été traité.
    fn events(&mut self, done: &mut Option<Planes>) -> DecoderResult<bool> {
        let mut any = false;
        while let Some(ev) = self.dec.next_event() {
            any = true;
            match ev {
                DecoderEvent::FormatChanged => {}
                DecoderEvent::FrameReady(h) => {
                    h.sync().map_err(|e| DecoderError::msg(format!("VA-API : {e}")))?;
                    let disp: Resolution = h.display_resolution();
                    let frame = h.video_frame();
                    let pitch = frame.get_plane_pitch();
                    let map = frame.map().map_err(|e| DecoderError::msg(format!("VA-API, lecture de l'image : {e}")))?;
                    let planes = map.get();
                    let (w, hh) = (disp.width as usize, disp.height as usize);
                    let (cw, ch) = (w.div_ceil(2), hh.div_ceil(2));
                    if planes.len() < 2 || pitch.len() < 2 {
                        return Err(DecoderError::msg("VA-API : image NV12 attendue"));
                    }
                    let mut y = Vec::with_capacity(w * hh);
                    for r in 0..hh {
                        y.extend_from_slice(&planes[0][r * pitch[0]..r * pitch[0] + w]);
                    }
                    let (mut u, mut v) = (Vec::with_capacity(cw * ch), Vec::with_capacity(cw * ch));
                    for r in 0..ch {
                        let row = &planes[1][r * pitch[1]..r * pitch[1] + cw * 2];
                        for c in 0..cw {
                            u.push(row[2 * c]);
                            v.push(row[2 * c + 1]);
                        }
                    }
                    *done = Some((w, hh, y, u, v));
                }
            }
        }
        Ok(any)
    }
}

impl H264Decoder for VaapiH264 {
    fn decode(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        let (w, h, y, u, v) = self.picture(data)?;
        Ok(DecodedFrame::new(crate::h264::yuv420_to_rgba(w, h, &y, &u, &v), w as u32, h as u32))
    }

    fn decode_yuv420(&mut self, data: &[u8]) -> DecoderResult<Yuv420Frame> {
        let (w, h, y, u, v) = self.picture(data)?;
        let cw = w.div_ceil(2);
        Yuv420Frame::new(u16::try_from(w).map_err(|_| DecoderError::msg("largeur"))?, u16::try_from(h).map_err(|_| DecoderError::msg("hauteur"))?, y, w, u, v, cw)
    }

    fn supports_yuv420(&self) -> bool {
        true
    }

    fn reset(&mut self) {
        let _ = self.tx.send(Req::Reset);
    }

    fn discard_pending(&mut self) {}
}
