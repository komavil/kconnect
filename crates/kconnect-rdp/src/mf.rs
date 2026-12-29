//! Décodage H.264 matériel par Media Foundation (Windows) pour le pipeline graphique RDP.
//!
//! Brique : le décodeur H.264 de Windows (`CLSID_MSH264DecoderMFT`, un `IMFTransform`) piloté par
//! le crate `windows` (liaisons officielles de Microsoft). Accélération : un périphérique D3D11
//! (avec prise en charge vidéo) est confié au décodeur par `MFT_MESSAGE_SET_D3D_MANAGER` : le
//! décodage passe alors par DXVA (GPU) ; les images NV12 sont relues par `IMFMediaBuffer::Lock`
//! puis passées en YUV 4:2:0 planaire. `MF_LOW_LATENCY` : une image sortie par unité d'accès.
//!
//! Repli : sans D3D11 matériel, sans décodeur H.264 enregistré (Windows N sans Media Feature
//! Pack, Wine sans GStreamer…) ou à la première erreur d'initialisation, [`open`] échoue et
//! l'appelant garde le décodeur logiciel Rust. `KCONNECT_MF=0` désactive Media Foundation.
//! COM/MF ne sont pas `Send` : le décodeur vit dans un fil dédié (MTA), comme pour VA-API.

use std::sync::mpsc;

use ironrdp_egfx::decode::{DecodedFrame, DecoderError, DecoderResult, H264Decoder, Yuv420Frame};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL_11_0};
use windows::Win32::Graphics::Direct3D11::{D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_SDK_VERSION, D3D11CreateDevice, ID3D11Device, ID3D11Multithread};
use windows::Win32::Media::MediaFoundation::*;
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CLSCTX_INPROC_SERVER, CoCreateInstance, CoInitializeEx};
use windows::core::Interface;

type Planes = (usize, usize, Vec<u8>, Vec<u8>, Vec<u8>);

enum Req {
    Decode(Vec<u8>, mpsc::Sender<DecoderResult<Planes>>),
    Reset,
}

pub struct MfH264 {
    tx: mpsc::Sender<Req>,
    mode: String,
}

struct Worker {
    mft: IMFTransform,
    provides_samples: bool,
    out_size: u32,
    width: u32,
    height: u32,
    stride: u32,
    ts: i64,
    _manager: Option<IMFDXGIDeviceManager>,
    mode: String,
}

fn e(what: &str, err: windows::core::Error) -> String {
    format!("{what} : {err}")
}

/// Ouvre le décodeur matériel ; `Err` (raison) si Media Foundation n'est pas utilisable.
pub fn open() -> Result<MfH264, String> {
    if std::env::var("KCONNECT_MF").is_ok_and(|v| v == "0") {
        return Err(kconnect_i18n::tr("Media Foundation désactivé (KCONNECT_MF=0)", "Media Foundation disabled (KCONNECT_MF=0)").into());
    }
    let (tx, rx) = mpsc::channel::<Req>();
    let (ready_tx, ready_rx) = mpsc::channel::<Result<String, String>>();
    std::thread::Builder::new()
        .name("kconnect-mf".into())
        .spawn(move || {
            let mut w = match unsafe { Worker::new() } {
                Ok(w) => {
                    let _ = ready_tx.send(Ok(w.mode.clone()));
                    w
                }
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };
            while let Ok(r) = rx.recv() {
                match r {
                    Req::Decode(data, reply) => {
                        let _ = reply.send(unsafe { w.picture(&data) }.map_err(DecoderError::msg));
                    }
                    Req::Reset => unsafe {
                        let _ = w.mft.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
                    },
                }
            }
            unsafe {
                let _ = w.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
                let _ = MFShutdown();
            }
        })
        .map_err(|x| x.to_string())?;
    let mode = ready_rx.recv().map_err(|_| kconnect_i18n::tr("fil Media Foundation arrêté", "Media Foundation thread stopped").to_string())??;
    Ok(MfH264 { tx, mode })
}

impl Worker {
    unsafe fn new() -> Result<Self, String> {
        unsafe {
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().map_err(|x| e("COM", x))?;
            MFStartup(MF_VERSION, MFSTARTUP_NOSOCKET).map_err(|x| e("MFStartup", x))?;
            // DXVA (GPU) d'abord : périphérique D3D11 vidéo confié au décodeur. S'il est refusé (pas
            // de GPU, pilote sans DXVA : E_NOINTERFACE vu sur Windows Server en VM VMware), le même
            // décodeur de Windows tourne en logiciel (multi-fil), avant le repli sur le décodeur Rust.
            // KCONNECT_MF_D3D=0 : logiciel directement (diagnostic).
            let want = !std::env::var("KCONNECT_MF_D3D").is_ok_and(|v| v == "0");
            let dxva = if want {
                Self::d3d_manager().and_then(|m| Self::create_mft(Some(&m)).map(|t| (t, m)))
            } else {
                Err(kconnect_i18n::tr("désactivé (KCONNECT_MF_D3D=0)", "disabled (KCONNECT_MF_D3D=0)").to_string())
            };
            match dxva {
                Ok((mft, m)) => Self::finish(mft, Some(m), "DXVA (GPU)".into()),
                Err(why) => Self::finish(Self::create_mft(None)?, None, kconnect_i18n::tf!("logiciel (DXVA indisponible : {why})", "software (DXVA unavailable: {why})")),
            }
        }
    }

    unsafe fn create_mft(manager: Option<&IMFDXGIDeviceManager>) -> Result<IMFTransform, String> {
        unsafe {
            let mft: IMFTransform = CoCreateInstance(&CLSID_MSH264DecoderMFT, None, CLSCTX_INPROC_SERVER).map_err(|x| e("décodeur H.264 de Windows", x))?;
            if let Ok(attr) = mft.GetAttributes() {
                let _ = attr.SetUINT32(&MF_LOW_LATENCY, 1);
                let _ = attr.SetUINT32(&CODECAPI_AVDecVideoAcceleration_H264, manager.is_some() as u32);
            }
            if let Some(m) = manager {
                mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, m.as_raw() as usize).map_err(|x| e("SET_D3D_MANAGER", x))?;
            }
            Ok(mft)
        }
    }

    unsafe fn d3d_manager() -> Result<IMFDXGIDeviceManager, String> {
        unsafe {
            let mut dev: Option<ID3D11Device> = None;
            D3D11CreateDevice(None, D3D_DRIVER_TYPE_HARDWARE, Default::default(), D3D11_CREATE_DEVICE_VIDEO_SUPPORT, Some(&[D3D_FEATURE_LEVEL_11_0]), D3D11_SDK_VERSION, Some(&mut dev), None, None)
                .map_err(|x| e("D3D11 (vidéo matérielle)", x))?;
            let dev = dev.ok_or("D3D11 : aucun périphérique")?;
            if let Ok(mt) = dev.cast::<ID3D11Multithread>() {
                let _ = mt.SetMultithreadProtected(true);
            }
            let mut token = 0u32;
            let mut manager: Option<IMFDXGIDeviceManager> = None;
            MFCreateDXGIDeviceManager(&mut token, &mut manager).map_err(|x| e("MFCreateDXGIDeviceManager", x))?;
            let manager = manager.ok_or("gestionnaire DXGI absent")?;
            manager.ResetDevice(&dev, token).map_err(|x| e("ResetDevice", x))?;
            Ok(manager)
        }
    }

    unsafe fn finish(mft: IMFTransform, manager: Option<IMFDXGIDeviceManager>, mode: String) -> Result<Self, String> {
        unsafe {
            let input = MFCreateMediaType().map_err(|x| e("MFCreateMediaType", x))?;
            input.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video).map_err(|x| e("type d'entrée", x))?;
            input.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264).map_err(|x| e("type d'entrée", x))?;
            mft.SetInputType(0, &input, 0).map_err(|x| e("SetInputType H.264", x))?;
            let mut w = Worker { mft, provides_samples: false, out_size: 0, width: 0, height: 0, stride: 0, ts: 0, _manager: manager, mode };
            w.negotiate_output()?;
            let _ = w.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
            let _ = w.mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
            Ok(w)
        }
    }

    /// Choisit la sortie NV12 et relit taille, pas et mode d'allocation des échantillons.
    unsafe fn negotiate_output(&mut self) -> Result<(), String> {
        unsafe {
            let mut i = 0;
            loop {
                let t = self.mft.GetOutputAvailableType(0, i).map_err(|x| e("pas de sortie NV12", x))?;
                if t.GetGUID(&MF_MT_SUBTYPE).is_ok_and(|g| g == MFVideoFormat_NV12) {
                    self.mft.SetOutputType(0, &t, 0).map_err(|x| e("SetOutputType NV12", x))?;
                    if let Ok(sz) = t.GetUINT64(&MF_MT_FRAME_SIZE) {
                        self.width = (sz >> 32) as u32;
                        self.height = sz as u32;
                    }
                    self.stride = t.GetUINT32(&MF_MT_DEFAULT_STRIDE).unwrap_or(self.width);
                    if let Ok(blob) = t.GetBlobSize(&MF_MT_MINIMUM_DISPLAY_APERTURE) {
                        if blob as usize == std::mem::size_of::<MFVideoArea>() {
                            let mut a = MFVideoArea::default();
                            let p = std::slice::from_raw_parts_mut(&mut a as *mut MFVideoArea as *mut u8, blob as usize);
                            if t.GetBlob(&MF_MT_MINIMUM_DISPLAY_APERTURE, p, None).is_ok() && a.Area.cx > 0 && a.Area.cy > 0 {
                                self.width = a.Area.cx as u32;
                                self.height = a.Area.cy as u32;
                            }
                        }
                    }
                    break;
                }
                i += 1;
            }
            let info = self.mft.GetOutputStreamInfo(0).map_err(|x| e("GetOutputStreamInfo", x))?;
            self.provides_samples = info.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0 as u32 | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0 as u32) != 0;
            self.out_size = info.cbSize;
            Ok(())
        }
    }

    unsafe fn picture(&mut self, data: &[u8]) -> Result<Planes, String> {
        unsafe {
            // AUD (délimiteur d'unité d'accès) ajouté en fin d'unité : le décodeur de Windows sait
            // ainsi que l'image est complète et la rend tout de suite (sans lui, il attend l'unité
            // suivante : vu sur Windows Server 2025 ; le décodeur de Wine n'attend pas).
            let mut annex_b = crate::h264::to_annex_b(data);
            annex_b.extend_from_slice(&[0, 0, 0, 1, 0x09, 0xF0]);
            let buf = MFCreateMemoryBuffer(annex_b.len() as u32).map_err(|x| e("MFCreateMemoryBuffer", x))?;
            let mut p = std::ptr::null_mut();
            buf.Lock(&mut p, None, None).map_err(|x| e("Lock", x))?;
            std::ptr::copy_nonoverlapping(annex_b.as_ptr(), p, annex_b.len());
            buf.Unlock().map_err(|x| e("Unlock", x))?;
            buf.SetCurrentLength(annex_b.len() as u32).map_err(|x| e("SetCurrentLength", x))?;
            let sample = MFCreateSample().map_err(|x| e("MFCreateSample", x))?;
            sample.AddBuffer(&buf).map_err(|x| e("AddBuffer", x))?;
            self.ts += 1;
            let _ = sample.SetSampleTime(self.ts * 166_666);
            self.mft.ProcessInput(0, &sample, 0).map_err(|x| e("ProcessInput", x))?;
            if let Some(p) = self.pull()? {
                return Ok(p);
            }
            // toujours rien : vidange (l'état de décodage et les références sont conservés)
            self.mft.ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0).map_err(|x| e("DRAIN", x))?;
            self.pull()?.ok_or_else(|| "Media Foundation : aucune image pour cette unité d'accès".to_string())
        }
    }

    /// Lit les images disponibles jusqu'à NEED_MORE_INPUT ; rend la dernière.
    unsafe fn pull(&mut self) -> Result<Option<Planes>, String> {
        unsafe {
            let mut last = None;
            for _ in 0..8 {
                let out_sample = if self.provides_samples {
                    None
                } else {
                    let s = MFCreateSample().map_err(|x| e("MFCreateSample", x))?;
                    let b = MFCreateMemoryBuffer(self.out_size.max(self.width * self.height * 3 / 2)).map_err(|x| e("MFCreateMemoryBuffer", x))?;
                    s.AddBuffer(&b).map_err(|x| e("AddBuffer", x))?;
                    Some(s)
                };
                let mut db = [MFT_OUTPUT_DATA_BUFFER { dwStreamID: 0, pSample: std::mem::ManuallyDrop::new(out_sample), dwStatus: 0, pEvents: std::mem::ManuallyDrop::new(None) }];
                let mut status = 0u32;
                let r = self.mft.ProcessOutput(0, &mut db, &mut status);
                let s = std::mem::ManuallyDrop::take(&mut db[0].pSample);
                drop(std::mem::ManuallyDrop::take(&mut db[0].pEvents));
                match r {
                    Ok(()) => {
                        if let Some(s) = s {
                            last = Some(self.read(&s)?);
                        }
                    }
                    Err(x) if x.code() == MF_E_TRANSFORM_STREAM_CHANGE => self.negotiate_output()?,
                    Err(x) if x.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => break,
                    Err(x) => return Err(e("ProcessOutput", x)),
                }
            }
            Ok(last)
        }
    }

    unsafe fn read(&self, s: &IMFSample) -> Result<Planes, String> {
        unsafe {
            let buf = s.ConvertToContiguousBuffer().map_err(|x| e("ConvertToContiguousBuffer", x))?;
            let (w, h) = (self.width as usize, self.height as usize);
            let (cw, ch) = (w.div_ceil(2), h.div_ceil(2));
            // pas réel : IMF2DBuffer s'il est là, sinon MF_MT_DEFAULT_STRIDE
            let (base, pitch, guard): (*const u8, usize, Box<dyn FnOnce()>) = match buf.cast::<IMF2DBuffer>() {
                Ok(b2) => {
                    let mut p = std::ptr::null_mut();
                    let mut pitch = 0i32;
                    b2.Lock2D(&mut p, &mut pitch).map_err(|x| e("Lock2D", x))?;
                    (p as *const u8, pitch.unsigned_abs() as usize, Box::new(move || {
                        let _ = b2.Unlock2D();
                    }))
                }
                Err(_) => {
                    let mut p = std::ptr::null_mut();
                    buf.Lock(&mut p, None, None).map_err(|x| e("Lock", x))?;
                    let b = buf.clone();
                    (p as *const u8, (self.stride as usize).max(w), Box::new(move || {
                        let _ = b.Unlock();
                    }))
                }
            };
            // le plan UV suit le plan Y, aligné sur la hauteur codée (multiple de 16)
            let coded_h = h.div_ceil(16) * 16;
            let len = buf.GetCurrentLength().unwrap_or(0) as usize;
            let uv_off = if len >= pitch * coded_h * 3 / 2 { pitch * coded_h } else { pitch * h };
            let mut y = Vec::with_capacity(w * h);
            let (mut u, mut v) = (Vec::with_capacity(cw * ch), Vec::with_capacity(cw * ch));
            for r in 0..h {
                y.extend_from_slice(std::slice::from_raw_parts(base.add(r * pitch), w));
            }
            for r in 0..ch {
                let row = std::slice::from_raw_parts(base.add(uv_off + r * pitch), cw * 2);
                for c in 0..cw {
                    u.push(row[2 * c]);
                    v.push(row[2 * c + 1]);
                }
            }
            guard();
            Ok((w, h, y, u, v))
        }
    }
}

impl MfH264 {
    /// « DXVA (GPU) » ou « logiciel (DXVA indisponible : …) ».
    pub fn mode(&self) -> &str {
        &self.mode
    }

    fn picture(&mut self, data: &[u8]) -> DecoderResult<Planes> {
        let (rtx, rrx) = mpsc::channel();
        self.tx.send(Req::Decode(data.to_vec(), rtx)).map_err(|_| DecoderError::msg("Media Foundation : fil arrêté"))?;
        rrx.recv().map_err(|_| DecoderError::msg("Media Foundation : fil arrêté"))?
    }
}

impl H264Decoder for MfH264 {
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
