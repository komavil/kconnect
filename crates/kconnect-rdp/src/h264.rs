//! Décodeur H.264 en Rust pur pour le pipeline graphique RDP (EGFX, AVC420/AVC444) :
//! `rust_h264` (MIT/Apache-2.0 ; Baseline à High, CAVLC/CABAC), branché sur le trait
//! `H264Decoder` d'IronRDP. Chaque unité d'accès RDP porte une image : on la finalise
//! aussitôt (`flush`), sans attendre l'image suivante.
//! (`rusty_h264-decoder` 0.17.4, essayé d'abord, décodait faux les macroblocs I_PCM :
//! test `h264_sans_perte_yuv_et_rgba`.) Le décodeur rend les plans YUV 4:2:0 ; le pipeline d'IronRDP
//! fait la conversion de couleurs prévue par MS-RDPEGFX (et recombine l'AVC444).

use ironrdp_egfx::decode::{DecodedFrame, DecoderError, DecoderResult, H264Decoder, Yuv420Frame};

struct Picture {
    width: usize,
    height: usize,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
}

pub struct RustH264 {
    dec: rust_h264::decoder::Decoder,
}

impl Default for RustH264 {
    fn default() -> Self {
        Self::new()
    }
}

impl RustH264 {
    pub fn new() -> Self {
        Self { dec: rust_h264::decoder::Decoder::new() }
    }

    fn picture(&mut self, data: &[u8]) -> DecoderResult<Picture> {
        let annex_b = to_annex_b(data);
        let mut last = None;
        for nal in rust_h264::nal::parse_annex_b(&annex_b) {
            match self.dec.decode_nal(&nal) {
                Ok(Some(f)) => last = Some(f),
                Ok(None) => {}
                Err(e) => return Err(DecoderError::msg(format!("H.264 : {e:?}"))),
            }
        }
        let f = self.dec.flush().or(last).ok_or_else(|| DecoderError::msg("H.264 : aucune image dans l'unité d'accès"))?;
        if f.bit_depth != 8 || f.chroma_width() * 2 < f.width || f.chroma_height() * 2 < f.height {
            return Err(DecoderError::msg("H.264 : seul le 4:2:0 8 bits est pris en charge (RDP AVC420/444)"));
        }
        Ok(Picture { width: f.width as usize, height: f.height as usize, y: f.y, u: f.u, v: f.v })
    }
}

/// Unités NAL au format AVC (longueur sur 4 octets) -> flux Annex B ; Annex B inchangé.
pub fn to_annex_b(data: &[u8]) -> Vec<u8> {
    if data.starts_with(&[0, 0, 1]) || data.starts_with(&[0, 0, 0, 1]) {
        return data.to_vec();
    }
    let mut out = Vec::with_capacity(data.len() + 16);
    let mut i = 0;
    while i + 4 <= data.len() {
        let n = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) as usize;
        i += 4;
        let end = (i + n).min(data.len());
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&data[i..end]);
        i = end;
    }
    out
}

/// YUV 4:2:0 -> RGBA, BT.709 pleine échelle (matrice de MS-RDPEGFX pour l'AVC420).
pub fn yuv420_to_rgba(width: usize, height: usize, y: &[u8], u: &[u8], v: &[u8]) -> Vec<u8> {
    let cw = width.div_ceil(2);
    let mut out = Vec::with_capacity(width * height * 4);
    for row in 0..height {
        for col in 0..width {
            let yy = f32::from(y[row * width + col]);
            let ci = (row / 2) * cw + col / 2;
            let cb = f32::from(u[ci]) - 128.0;
            let cr = f32::from(v[ci]) - 128.0;
            let r = yy + 1.5748 * cr;
            let g = yy - 0.1873 * cb - 0.4681 * cr;
            let b = yy + 1.8556 * cb;
            out.extend_from_slice(&[r.round().clamp(0.0, 255.0) as u8, g.round().clamp(0.0, 255.0) as u8, b.round().clamp(0.0, 255.0) as u8, 255]);
        }
    }
    out
}

impl H264Decoder for RustH264 {
    fn decode(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        let f = self.picture(data)?;
        let rgba = yuv420_to_rgba(f.width, f.height, &f.y, &f.u, &f.v);
        Ok(DecodedFrame::new(rgba, f.width as u32, f.height as u32))
    }

    fn decode_yuv420(&mut self, data: &[u8]) -> DecoderResult<Yuv420Frame> {
        let f = self.picture(data)?;
        let (w, h) = (u16::try_from(f.width).map_err(|_| DecoderError::msg("largeur H.264"))?, u16::try_from(f.height).map_err(|_| DecoderError::msg("hauteur H.264"))?);
        let cw = f.width.div_ceil(2);
        Yuv420Frame::new(w, h, f.y, f.width, f.u, f.v, cw)
    }

    fn supports_yuv420(&self) -> bool {
        true
    }

    fn reset(&mut self) {
        self.dec = rust_h264::decoder::Decoder::new();
    }

    fn discard_pending(&mut self) {}
}

/// Décodeur matériel avec repli : à la première erreur du décodeur matériel (pilote, profil non
/// pris en charge…), bascule définitivement sur le décodeur Rust et redécode la même unité.
pub struct Fallback {
    hw: Option<Box<dyn H264Decoder>>,
    sw: RustH264,
}

impl Fallback {
    pub fn new(hw: Box<dyn H264Decoder>) -> Self {
        Self { hw: Some(hw), sw: RustH264::new() }
    }

    /// Vrai tant que le décodeur matériel est employé.
    pub fn is_hardware(&self) -> bool {
        self.hw.is_some()
    }

    fn give_up(&mut self, e: &dyn std::fmt::Display) {
        tracing::warn!("H.264 : décodeur matériel en échec ({e}), repli sur le décodeur logiciel");
        self.hw = None;
    }
}

impl H264Decoder for Fallback {
    fn decode(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        if let Some(hw) = self.hw.as_mut() {
            match hw.decode(data) {
                Ok(f) => return Ok(f),
                Err(e) => self.give_up(&e),
            }
        }
        self.sw.decode(data)
    }

    fn decode_yuv420(&mut self, data: &[u8]) -> DecoderResult<Yuv420Frame> {
        if let Some(hw) = self.hw.as_mut() {
            match hw.decode_yuv420(data) {
                Ok(f) => return Ok(f),
                Err(e) => self.give_up(&e),
            }
        }
        self.sw.decode_yuv420(data)
    }

    fn supports_yuv420(&self) -> bool {
        true
    }

    fn reset(&mut self) {
        if let Some(hw) = self.hw.as_mut() {
            hw.reset();
        }
        self.sw.reset();
    }

    fn discard_pending(&mut self) {
        if let Some(hw) = self.hw.as_mut() {
            hw.discard_pending();
        }
        self.sw.discard_pending();
    }
}
