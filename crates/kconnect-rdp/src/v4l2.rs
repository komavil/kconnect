//! Décodage H.264 matériel par V4L2 « mémoire à mémoire » avec état (Raspberry Pi 4 : décodeur
//! `bcm2835-codec`, nœud /dev/video10) pour le pipeline graphique RDP.
//!
//! Brique : crate **v4l2r** (ChromeOS, MIT/BSD, Rust ; module `decoder::stateful`) — files OUTPUT
//! (H.264 Annex B) et CAPTURE (images décodées, demandées en YU12 = I420), fil de capture interne.
//! Chaque unité d'accès est déposée dans un tampon OUTPUT ; l'image correspondante est relue dans le
//! tampon CAPTURE (mmap), recopiée en plans YUV 4:2:0 à partir du pas réel (`bytesperline`).
//!
//! Repli : nœud absent, pas de H.264 sur la file OUTPUT, ou erreur d'ouverture -> [`open`] échoue ;
//! erreur ou absence d'image ensuite -> `h264::Fallback` bascule sur le décodeur Rust.
//! `KCONNECT_V4L2=0` désactive, `KCONNECT_V4L2_DEVICE` change le nœud (défaut /dev/video10).
//! Écrit le 2026-12-06.

use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use ironrdp_egfx::decode::{DecodedFrame, DecoderError, DecoderResult, H264Decoder, Yuv420Frame};

type Planes = (usize, usize, Vec<u8>, Vec<u8>, Vec<u8>);

/// Disposition d'une image CAPTURE (un seul plan mémoire).
#[derive(Clone, Debug, PartialEq)]
pub struct Layout {
    /// Code FourCC : `YU12` (I420), `YV12` ou `NV12`.
    pub fourcc: [u8; 4],
    /// Hauteur du tampon (alignée), qui place les plans de chrominance.
    pub buf_height: usize,
    /// Pas de la luminance en octets.
    pub stride: usize,
    /// Partie visible.
    pub width: usize,
    pub height: usize,
}

/// Recopie une image CAPTURE en plans I420 serrés (largeur visible).
pub fn to_i420(l: &Layout, d: &[u8]) -> Result<Planes, String> {
    let (w, h, s, bh) = (l.width, l.height, l.stride, l.buf_height.max(l.height));
    let (cw, ch) = (w.div_ceil(2), h.div_ceil(2));
    let luma = s * bh;
    let need = match &l.fourcc {
        b"NV12" => luma + s * bh.div_ceil(2),
        b"YU12" | b"YV12" => luma + 2 * (s / 2) * bh.div_ceil(2),
        f => return Err(format!("format CAPTURE non géré : {}", String::from_utf8_lossy(f))),
    };
    if d.len() < need.min(luma + 1) || w > s {
        return Err(format!("tampon CAPTURE trop court ({} < {need}) ou pas incohérent", d.len()));
    }
    let row = |off: usize, len: usize| d.get(off..off + len).ok_or_else(|| "tampon CAPTURE trop court".to_string());
    let mut y = Vec::with_capacity(w * h);
    for r in 0..h {
        y.extend_from_slice(row(r * s, w)?);
    }
    let (mut u, mut v) = (Vec::with_capacity(cw * ch), Vec::with_capacity(cw * ch));
    match &l.fourcc {
        b"NV12" => {
            for r in 0..ch {
                for p in row(luma + r * s, cw * 2)?.chunks(2) {
                    u.push(p[0]);
                    v.push(p[1]);
                }
            }
        }
        f => {
            let cs = s / 2;
            let (a, b) = (luma, luma + cs * bh.div_ceil(2));
            let (uo, vo) = if f == b"YU12" { (a, b) } else { (b, a) };
            for r in 0..ch {
                u.extend_from_slice(row(uo + r * cs, cw)?);
                v.extend_from_slice(row(vo + r * cs, cw)?);
            }
        }
    }
    Ok((w, h, y, u, v))
}

enum Req {
    Decode(Vec<u8>, mpsc::Sender<DecoderResult<Planes>>),
}

pub struct V4l2H264 {
    tx: mpsc::Sender<Req>,
    device: String,
}

/// Ouvre le décodeur du nœud V4L2 ; `Err` (raison) s'il n'est pas utilisable.
pub fn open() -> Result<V4l2H264, String> {
    if std::env::var("KCONNECT_V4L2").is_ok_and(|v| v == "0") {
        return Err(kconnect_i18n::tr("V4L2 désactivé (KCONNECT_V4L2=0)", "V4L2 disabled (KCONNECT_V4L2=0)").into());
    }
    let device = std::env::var("KCONNECT_V4L2_DEVICE").unwrap_or_else(|_| "/dev/video10".into());
    if !Path::new(&device).exists() {
        return Err(kconnect_i18n::tf!("{device} absent (pas de décodeur V4L2 M2M)", "{device} missing (no V4L2 M2M decoder)"));
    }
    let (tx, rx) = mpsc::channel::<Req>();
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    let dev = device.clone();
    std::thread::Builder::new()
        .name("kconnect-v4l2".into())
        .spawn(move || {
            if let Err(e) = worker(&dev, rx, &ready_tx) {
                let _ = ready_tx.send(Err(e));
            }
        })
        .map_err(|e| e.to_string())?;
    ready_rx.recv().map_err(|_| kconnect_i18n::tr("fil V4L2 arrêté", "V4L2 thread stopped").to_string())??;
    Ok(V4l2H264 { tx, device })
}

fn worker(dev: &str, rx: mpsc::Receiver<Req>, ready: &mpsc::Sender<Result<(), String>>) -> Result<(), String> {
    use v4l2r::decoder::stateful::Decoder;
    use v4l2r::decoder::{DecoderEvent, FormatChangedReply};
    use v4l2r::device::queue::FormatBuilder;
    use v4l2r::device::queue::handles_provider::MmapProvider;
    use v4l2r::memory::{MemoryType, MmapHandle};
    use v4l2r::{Format, PixelFormat, PlaneLayout, Rect};

    let layout: Arc<Mutex<Option<Layout>>> = Arc::new(Mutex::new(None));
    let (ftx, frx) = mpsc::channel::<Result<Planes, String>>();
    let lay = layout.clone();
    let event_cb = move |ev: DecoderEvent<MmapProvider>| {
        let DecoderEvent::FrameDecoded(dq) = ev else { return };
        let used = *dq.data.get_first_plane().bytesused as usize;
        if used == 0 {
            return;
        }
        let Some(l) = lay.lock().ok().and_then(|g| g.clone()) else { return };
        let r = match dq.get_plane_mapping(0) {
            Some(m) => to_i420(&l, &m[..used.min(m.len())]),
            None => Err("projection du tampon CAPTURE impossible".into()),
        };
        let _ = ftx.send(r);
    };
    let lay = layout.clone();
    let format_cb = move |f: FormatBuilder, rect: Rect, min_buffers: usize| -> anyhow::Result<FormatChangedReply<MmapProvider>> {
        let fmt: Format = f.set_pixelformat(b"YU12").apply()?;
        let fourcc: [u8; 4] = fmt.pixelformat.into();
        let stride = fmt.plane_fmt.first().map(|p| p.bytesperline as usize).unwrap_or(fmt.width as usize);
        let (w, h) = if rect.width > 0 && rect.height > 0 { (rect.width, rect.height) } else { (fmt.width, fmt.height) };
        if let Ok(mut g) = lay.lock() {
            *g = Some(Layout { fourcc, buf_height: fmt.height as usize, stride, width: w as usize, height: h as usize });
        }
        Ok(FormatChangedReply { provider: MmapProvider::new(&fmt), mem_type: MemoryType::Mmap, num_buffers: min_buffers + 2 })
    };
    let mut dec = Decoder::open(Path::new(dev))
        .map_err(|e| format!("{dev} : {e}"))?
        .set_output_format(|f| {
            let h264: PixelFormat = b"H264".into();
            let fmt: Format = f.set_pixelformat(h264).set_planes_layout(vec![PlaneLayout { sizeimage: 2 << 20, ..Default::default() }]).apply()?;
            anyhow::ensure!(fmt.pixelformat == h264, "H.264 non pris en charge par {dev}");
            Ok(())
        })
        .map_err(|e| format!("file OUTPUT : {e}"))?
        .allocate_output_buffers::<Vec<MmapHandle>>(4)
        .map_err(|e| format!("tampons OUTPUT : {e}"))?
        .start(|_| (), event_cb, format_cb)
        .map_err(|e| kconnect_i18n::tf!("démarrage du décodeur : {e}", "decoder start: {e}"))?;
    let _ = ready.send(Ok(()));

    let mut n = 0i64;
    while let Ok(Req::Decode(data, reply)) = rx.recv() {
        while frx.try_recv().is_ok() {} // images en retard d'une unité précédente : écartées
        let mut annex_b = crate::h264::to_annex_b(&data);
        annex_b.extend_from_slice(&[0, 0, 0, 1, 0x09, 0xF0]); // AUD : fin d'unité d'accès
        let r = (|| -> Result<Planes, String> {
            let buf = dec.get_buffer().map_err(|e| format!("tampon OUTPUT : {e}"))?;
            {
                let mut m = buf.get_plane_mapping(0).ok_or("projection du tampon OUTPUT impossible")?;
                let dst = m.as_mut();
                if annex_b.len() > dst.len() {
                    return Err(format!("unité H.264 trop grande ({} > {})", annex_b.len(), dst.len()));
                }
                dst[..annex_b.len()].copy_from_slice(&annex_b);
            }
            n += 1;
            buf.set_timestamp(nix::sys::time::TimeVal::new(n, 0)).queue(&[annex_b.len()]).map_err(|e| format!("mise en file : {e}"))?;
            match frx.recv_timeout(Duration::from_millis(if n == 1 { 2000 } else { 500 })) {
                Ok(r) => r,
                Err(_) => {
                    let _ = dec.kick();
                    frx.recv_timeout(Duration::from_millis(300)).map_err(|_| "V4L2 : aucune image pour cette unité d'accès".to_string())?
                }
            }
        })();
        let _ = reply.send(r.map_err(DecoderError::msg));
    }
    let _ = dec.stop();
    Ok(())
}

impl V4l2H264 {
    pub fn device(&self) -> &str {
        &self.device
    }

    fn picture(&mut self, data: &[u8]) -> DecoderResult<Planes> {
        let (rtx, rrx) = mpsc::channel();
        self.tx.send(Req::Decode(data.to_vec(), rtx)).map_err(|_| DecoderError::msg("V4L2 : fil arrêté"))?;
        rrx.recv().map_err(|_| DecoderError::msg("V4L2 : fil arrêté"))?
    }
}

impl H264Decoder for V4l2H264 {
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

    fn reset(&mut self) {}

    fn discard_pending(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(w: usize, h: usize) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let y = (0..w * h).map(|i| (i * 7) as u8).collect();
        let u = (0..w * h / 4).map(|i| (i * 3 + 1) as u8).collect();
        let v = (0..w * h / 4).map(|i| (i * 5 + 2) as u8).collect();
        (y, u, v)
    }

    /// Tampons YU12 / YV12 / NV12 avec pas et hauteur alignés (comme bcm2835-codec : 32 / 16).
    #[test]
    fn capture_vers_i420() {
        let (w, h, s, bh) = (20usize, 10usize, 32usize, 16usize);
        let (y, u, v) = img(w, h);
        let (cw, ch) = (w / 2, h / 2);
        let mut luma = vec![0xEEu8; s * bh];
        for r in 0..h {
            luma[r * s..r * s + w].copy_from_slice(&y[r * w..(r + 1) * w]);
        }
        let plane = |p: &[u8]| {
            let mut c = vec![0xEEu8; (s / 2) * (bh / 2)];
            for r in 0..ch {
                c[r * s / 2..r * s / 2 + cw].copy_from_slice(&p[r * cw..(r + 1) * cw]);
            }
            c
        };
        let l = |f: &[u8; 4]| Layout { fourcc: *f, buf_height: bh, stride: s, width: w, height: h };
        let yu12 = [luma.clone(), plane(&u), plane(&v)].concat();
        assert_eq!(to_i420(&l(b"YU12"), &yu12).unwrap(), (w, h, y.clone(), u.clone(), v.clone()));
        let yv12 = [luma.clone(), plane(&v), plane(&u)].concat();
        assert_eq!(to_i420(&l(b"YV12"), &yv12).unwrap(), (w, h, y.clone(), u.clone(), v.clone()));
        let mut uv = vec![0xEEu8; s * (bh / 2)];
        for r in 0..ch {
            for c in 0..cw {
                uv[r * s + 2 * c] = u[r * cw + c];
                uv[r * s + 2 * c + 1] = v[r * cw + c];
            }
        }
        let nv12 = [luma, uv].concat();
        assert_eq!(to_i420(&l(b"NV12"), &nv12).unwrap(), (w, h, y, u, v));
        assert!(to_i420(&l(b"RGBP"), &nv12[..10]).is_err());
        assert!(to_i420(&l(b"YU12"), &[0u8; 10]).is_err());
    }

    #[test]
    fn noeud_absent_refus_propre() {
        // SAFETY (test) : variable propre à ce processus de test, lue seulement par open()
        unsafe { std::env::set_var("KCONNECT_V4L2_DEVICE", "/dev/kconnect-inexistant") };
        let e = open().err().expect("doit échouer");
        assert!(e.contains("absent"), "{e}");
        unsafe { std::env::remove_var("KCONNECT_V4L2_DEVICE") };
    }
}
