//! Windows' remote desktop (RDP). The engine opens no connections: it receives the bytes already decrypted by the app's
//! TLS and says which ones to send.
use ironrdp::{
    connector::{
        self, ClientConnector, ClientConnectorState, ConnectorError, ConnectorErrorKind, ConnectorResult, Credentials,
        DesktopSize, Sequence, ServerName,
        connection_activation::{ConnectionActivationSequence, ConnectionActivationState},
        credssp::{CredsspAuth, CredsspSequence},
        sspi,
    },
    displaycontrol::client::DisplayControlClient,
    dvc::DrdynvcClient,
    graphics::image_processing::PixelFormat,
    input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations},
    pdu::{
        Action, WriteBuf, gcc,
        geometry::{InclusiveRectangle, Rectangle},
        nego,
        rdp::{
            capability_sets::{self, client_codecs_capabilities},
            client_info::{PerformanceFlags, TimezoneInfo},
        },
    },
    session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput, GracefulDisconnectReason, image::DecodedImage},
};
use plancia_motore::{tr, x224};
use serde_json::Value;
use std::time::{Duration, Instant};
use x509_cert::der::{Decode, Reader, SliceReader};

/// Beyond this size a server message isn't credible.
const TOO_BIG: usize = 32 << 20;

enum Phase {
    /// The greeting has left: now the app has to do the TLS.
    Greeting(Box<ClientConnector>),
    SignIn(Box<ClientConnector>, Box<CredsspSequence>),
    Connecting(Box<ClientConnector>),
    Open(Box<Live>),
    Ended,
}
struct Live {
    phase: ActiveStage,
    image: DecodedImage,
    factory: connector::connection_activation::ConnectionActivationFactory,
    reactivation: Option<Box<ConnectionActivationSequence>>,
    redraw: (bool, bool),
    /** The server sends no images. */
    paused: bool,
}

pub struct Desktop {
    phase: Phase,
    server: String,
    buf: Vec<u8>,
    keyboard: Database,
    dirty: Option<InclusiveRectangle>,
    pending: Option<(u32, u32)>,
    /** Before then, no other sizes. */
    quiet_until: Option<Instant>,
    /** The screen is being looked at. */
    in_front: bool,
    restart: x224::Restart,
}
/// What happened after a step: bytes to send to the server, or the end with the reason.
pub enum StepResult {
    Connecting(Vec<u8>),
    Open(Vec<u8>),
    Ended(String),
}

#[expect(deprecated, reason = "Config vuole tutti i campi")]
fn config(q: &Value) -> connector::Config {
    let t = |k: &str| q[k].as_str().unwrap_or("").to_owned();
    let n = |k: &str, d: u64| q[k].as_u64().unwrap_or(d).clamp(200, 8192) as u16;
    connector::Config {
        credentials: Credentials::UsernamePassword { username: t("utente"), password: t("password") },
        domain: Some(t("dominio")).filter(|d| !d.is_empty()),
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        keyboard_type: gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0x409,
        keyboard_functional_keys_count: 12,
        connection_type: gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width: n("larga", 1280) & !1, height: n("alta", 800) },
        monitor_layout: None,
        bitmap: Some(connector::BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs: client_codecs_capabilities(&[]).unwrap_or_default(),
            drawing_orders: false,
        }),
        client_build: x224::BUILD,
        client_name: "Plancia".into(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".into(),
        platform: capability_sets::MajorPlatformType::ANDROID,
        // The pointer isn't drawn: on the phone one touches.
        enable_server_pointer: false,
        pointer_software_rendering: false,
        request_data: None,
        autologon: !t("utente").is_empty(),
        enable_audio_playback: false,
        audio_playback_mode: None,
        enable_audio_capture: false,
        redirect_multiple_audio_devices: false,
        compression_type: None,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: gcc::RdpVersion::V5_PLUS,
        performance_flags: PerformanceFlags::DISABLE_WALLPAPER
            | PerformanceFlags::DISABLE_FULLWINDOWDRAG
            | PerformanceFlags::DISABLE_MENUANIMATIONS
            | PerformanceFlags::ENABLE_FONT_SMOOTHING,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: capability_sets::RailSupportLevel::empty(),
    }
}
/// The public key inside the certificate: network sign-in (NLA) ties it to the password, so a server in the middle
/// can't use it.
fn public_key(cert: &[u8]) -> Option<Vec<u8>> {
    let mut r = SliceReader::new(cert).ok()?;
    let c = x509_cert::Certificate::decode(&mut r).ok()?;
    let _ = r.is_finished();
    c.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().map(<[u8]>::to_vec)
}
fn explain(e: &ConnectorError, sign_in: bool) -> String {
    use nego::FailureCode as F;
    match e.kind() {
        ConnectorErrorKind::AccessDenied => tr!("L'utente non ha il permesso di collegarsi in Desktop remoto"),
        ConnectorErrorKind::Credssp(x) => match x.nstatus {
            Some(sspi::credssp::NStatusCode::WRONG_PASSWORD) => tr!("Password errata"),
            _ => tr!("Accesso rifiutato: controlla utente, password e dominio"),
        },
        ConnectorErrorKind::Negotiation(f)
            if matches!(f.code(), F::SSL_NOT_ALLOWED_BY_SERVER | F::SSL_CERT_NOT_ON_SERVER) =>
        {
            tr!("Il server offre solo la vecchia sicurezza RDP senza TLS: attiva TLS o NLA sul server")
        }
        ConnectorErrorKind::Negotiation(_) => tr!("Il server non accetta il tipo di sicurezza proposto"),
        _ if sign_in => tr!("Accesso rifiutato: controlla utente, password e dominio"),
        _ => tr!("Connessione RDP non riuscita"),
    }
}
/// xrdp asks for the licence with a dummy RSA key, a little shorter than the 512 bits it declares, and IronRDP refuses
/// it. Nobody reads the answer and it already travels inside the TLS: it is enough that the key has the declared
/// length.
fn xrdp_license(p: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    const RSA: &[u8] = b"RSA1\x48\0\0\0\0\x02\0\0";
    let Some(i) = p.windows(RSA.len()).position(|w| w == RSA).map(|i| i + 83) else { return p.into() };
    if p.get(i).is_none_or(|b| b & 0x80 != 0) {
        return p.into();
    }
    let mut v = p.to_vec();
    v[i] |= 0x80;
    v.into()
}
fn union(a: Option<InclusiveRectangle>, b: InclusiveRectangle) -> InclusiveRectangle {
    match a {
        Some(a) => a.union(&b),
        None => b,
    }
}

impl Desktop {
    /// Also returns the first greeting, to be sent before the TLS.
    pub fn create(q: &Value) -> Result<(Self, Vec<u8>), String> {
        // The phone's address reaches the server but is of no use: the real one isn't given.
        let mut c = ClientConnector::new(config(q), ([127, 0, 0, 1], 0).into())
            .with_static_channel(DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(|_| Ok(vec![]))));
        let mut o = WriteBuf::new();
        c.step_no_input(&mut o).map_err(|e| explain(&e, false))?;
        Ok((
            Self {
                phase: Phase::Greeting(Box::new(c)),
                server: q["server"].as_str().unwrap_or("").to_owned(),
                buf: vec![],
                keyboard: Database::new(),
                dirty: None,
                pending: None,
                quiet_until: None,
                in_front: true,
                restart: x224::Restart::default(),
            },
            x224::anonymous(o.filled()),
        ))
    }
    /// Answer to the greeting and the server's certificate, once the TLS is done. No certificate means the server
    /// refused.
    pub fn secure(&mut self, reply: &[u8], cert: &[u8]) -> StepResult {
        let r = self.do_secure(reply, cert);
        self.outcome(r)
    }
    /// Bytes that arrived from the server.
    pub fn receive(&mut self, data: &[u8]) -> StepResult {
        if matches!(self.phase, Phase::Connecting(_) | Phase::Open(_)) {
            let v = self.restart.push(data);
            self.buf.extend(v)
        } else {
            self.buf.extend_from_slice(data)
        }
        let r = if self.buf.len() > TOO_BIG { Err(tr!("Connessione interrotta")) } else { self.pump() };
        self.outcome(r)
    }
    fn outcome(&mut self, r: Result<Vec<u8>, String>) -> StepResult {
        match r {
            Err(m) => {
                self.phase = Phase::Ended;
                self.buf = vec![];
                StepResult::Ended(m)
            }
            Ok(o) if matches!(self.phase, Phase::Open(_)) => StepResult::Open(o),
            Ok(o) => StepResult::Connecting(o),
        }
    }
    fn do_secure(&mut self, reply: &[u8], cert: &[u8]) -> Result<Vec<u8>, String> {
        let Phase::Greeting(mut c) = std::mem::replace(&mut self.phase, Phase::Ended) else {
            return Err(tr!("Connessione interrotta"));
        };
        let mut o = WriteBuf::new();
        c.step(reply, None, &mut o).map_err(|e| explain(&e, false))?;
        if !c.should_perform_security_upgrade() || cert.is_empty() {
            return Err(tr!("Il server ha rifiutato il tipo di sicurezza richiesto"));
        }
        c.mark_security_upgrade_as_done();
        if !c.should_perform_credssp() {
            self.phase = Phase::Connecting(c);
            self.advance(&mut o)?;
            return Ok(o.into_inner());
        }
        let k = public_key(cert).ok_or_else(|| tr!("Risposta RDP non valida"))?;
        // Only NTLM: Kerberos would want to talk to the domain controller, which usually can't be reached from the
        // phone.
        let (mut s, first) =
            CredsspSequence::init_for_connector(&c, ServerName::new(self.server.clone()), k, CredsspAuth::Ntlm)
                .map_err(|e| explain(&e, true))?;
        Self::sign_in(&mut s, first, &mut o).map_err(|e| explain(&e, true))?;
        self.phase = Phase::SignIn(c, Box::new(s));
        Ok(o.into_inner())
    }
    fn sign_in(s: &mut CredsspSequence, r: sspi::credssp::TsRequest, o: &mut WriteBuf) -> ConnectorResult<()> {
        let x = s
            .process_ts_request(r)
            .resolve_to_result()
            .map_err(|e| ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e)))?;
        s.handle_process_result(x, o).map(|_| ())
    }
    /// Steps that wait for nothing from the server.
    fn advance(&mut self, o: &mut WriteBuf) -> Result<(), String> {
        loop {
            let Phase::Connecting(c) = &mut self.phase else { return Ok(()) };
            if matches!(c.state, ClientConnectorState::Connected { .. } | ClientConnectorState::Redirected { .. }) {
                return self.open();
            }
            if c.should_perform_multitransport() {
                c.skip_multitransport(o).map_err(|e| explain(&e, false))?;
                continue;
            }
            if c.next_pdu_hint().is_some() {
                return Ok(());
            }
            c.step_no_input(o).map_err(|e| explain(&e, false))?;
        }
    }
    fn open(&mut self) -> Result<(), String> {
        let Phase::Connecting(mut c) = std::mem::replace(&mut self.phase, Phase::Ended) else { return Ok(()) };
        let Some(connector::ConnectionOutcome::Connected(r)) = c.state.take_outcome() else {
            return Err(tr!("Il server vuole mandarti su un altro computer: collegati direttamente a quello"));
        };
        let phase = ActiveStageBuilder {
            static_channels: r.static_channels,
            user_channel_id: r.user_channel_id,
            io_channel_id: r.io_channel_id,
            message_channel_id: r.message_channel_id,
            share_id: r.share_id,
            compression_type: r.compression_type,
            enable_server_pointer: r.enable_server_pointer,
            pointer_software_rendering: r.pointer_software_rendering,
        }
        .build();
        let d = r.desktop_size;
        self.phase = Phase::Open(Box::new(Live {
            phase,
            image: DecodedImage::new(PixelFormat::RgbA32, d.width, d.height),
            factory: r.activation_factory,
            reactivation: None,
            redraw: (r.refresh_rect_support, r.suppress_output_support),
            paused: false,
        }));
        self.mark_all();
        Ok(())
    }
    fn mark_all(&mut self) {
        if let Phase::Open(v) = &self.phase {
            let (w, h) = (v.image.width(), v.image.height());
            if w > 0 && h > 0 {
                self.dirty = Some(InclusiveRectangle { left: 0, top: 0, right: w - 1, bottom: h - 1 })
            }
        }
    }

    fn pump(&mut self) -> Result<Vec<u8>, String> {
        let mut o = WriteBuf::new();
        let mut from = 0;
        loop {
            let b = &self.buf[from..];
            if b.is_empty() {
                break;
            }
            let broken = |_| tr!("Risposta RDP non valida");
            let n = match &self.phase {
                Phase::SignIn(_, s) => {
                    s.next_pdu_hint().map(|h| h.find_size(b)).transpose().map_err(broken)?.flatten().map(|x| x.1)
                }
                Phase::Connecting(c) => {
                    c.next_pdu_hint().map(|h| h.find_size(b)).transpose().map_err(broken)?.flatten().map(|x| x.1)
                }
                Phase::Open(_) => ironrdp::pdu::find_size(b).map_err(broken)?.map(|p| p.length),
                Phase::Greeting(_) | Phase::Ended => return Err(tr!("Connessione interrotta")),
            };
            let Some(n) = n else { break };
            if n == 0 {
                return Err(tr!("Risposta RDP non valida"));
            }
            if b.len() < n {
                break;
            }
            let piece = self.buf[from..from + n].to_vec();
            from += n;
            self.piece(&piece, &mut o)?;
        }
        self.buf.drain(..from);
        self.request_size(&mut o);
        self.curtain(&mut o);
        Ok(o.into_inner())
    }
    fn piece(&mut self, p: &[u8], o: &mut WriteBuf) -> Result<(), String> {
        match &mut self.phase {
            Phase::SignIn(c, s) => {
                let r = (|| -> ConnectorResult<()> {
                    if let Some(r) = s.decode_server_message(p)? {
                        Self::sign_in(s, r, o)?
                    }
                    Ok(())
                })();
                r.map_err(|e| explain(&e, true))?;
                if s.next_pdu_hint().is_none() {
                    c.mark_credssp_as_done();
                    let Phase::SignIn(c, _) = std::mem::replace(&mut self.phase, Phase::Ended) else { return Ok(()) };
                    self.phase = Phase::Connecting(c);
                    self.advance(o)?
                }
                Ok(())
            }
            Phase::Connecting(c) => {
                c.step(&xrdp_license(p), None, o).map_err(|e| explain(&e, false))?;
                self.advance(o)
            }
            Phase::Open(v) => {
                let mark_all = Self::live(v, p, o, &mut self.dirty)?;
                if mark_all {
                    self.quiet_until = Some(Instant::now() + Duration::from_millis(1000));
                    self.mark_all()
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    /// True = the desktop changed size.
    fn live(v: &mut Live, p: &[u8], o: &mut WriteBuf, dirty: &mut Option<InclusiveRectangle>) -> Result<bool, String> {
        let interrupted = |_| tr!("Connessione interrotta");
        if let Some(r) = &mut v.reactivation {
            // Before the new activation an old image can still arrive: it is thrown away.
            if p[0] != 3 {
                return Ok(false);
            }
            r.step(p, None, o).map_err(|e| explain(&e, false))?;
            while !matches!(r.connection_activation_state(), ConnectionActivationState::Finalized { .. })
                && r.next_pdu_hint().is_none()
            {
                r.step_no_input(o).map_err(|e| explain(&e, false))?;
            }
            let ConnectionActivationState::Finalized {
                desktop_size: d,
                share_id,
                enable_server_pointer,
                pointer_software_rendering,
                static_channel_chunk_size,
                ..
            } = r.connection_activation_state()
            else {
                return Ok(false);
            };
            let ok = v.phase.reactivate(
                r.io_channel_id(),
                r.user_channel_id(),
                share_id,
                enable_server_pointer,
                pointer_software_rendering,
                static_channel_chunk_size,
            );
            if !ok {
                return Err(tr!("Risposta RDP non valida"));
            }
            v.image = DecodedImage::new(PixelFormat::RgbA32, d.width, d.height);
            v.reactivation = None;
            v.paused = false;
            return Ok(true);
        }
        let action = Action::from_fp_output_header(p[0]).map_err(|_| tr!("Risposta RDP non valida"))?;
        for u in v.phase.process(&mut v.image, action, p, None).map_err(|_| tr!("Connessione interrotta"))? {
            match u {
                ActiveStageOutput::ResponseFrame(b) => o.write_slice(&b),
                ActiveStageOutput::GraphicsUpdate(r) => *dirty = Some(union(dirty.take(), r)),
                ActiveStageOutput::DeactivateAll => v.reactivation = Some(Box::new(v.factory.create())),
                ActiveStageOutput::Terminate(GracefulDisconnectReason::Other(m)) => {
                    let m = m.trim().to_owned();
                    return Err(if m.is_empty() { tr!("Sessione terminata") } else { m });
                }
                ActiveStageOutput::Terminate(_) => return Err(tr!("Sessione terminata")),
                _ => {}
            }
        }
        if v.phase.take_bitmap_recovery_request() {
            for b in v
                .phase
                .request_full_redraw(v.image.width(), v.image.height(), v.redraw.0, v.redraw.1)
                .map_err(interrupted)?
            {
                o.write_slice(&b)
            }
        }
        Ok(false)
    }

    /// New size: it leaves as soon as the server is ready to receive it. Servers that can't change it ignore it. One at
    /// a time: if the second arrives before the first is on the screen, xrdp 0.9 loses the memory it shares with the
    /// desktop and closes the session.
    pub fn resize(&mut self, w: u32, h: u32) -> Vec<u8> {
        self.pending = Some((w.clamp(200, 8192) & !1, h.clamp(200, 8192)));
        let mut o = WriteBuf::new();
        self.request_size(&mut o);
        o.into_inner()
    }
    fn request_size(&mut self, o: &mut WriteBuf) {
        let (Phase::Open(v), Some((w, h))) = (&mut self.phase, self.pending) else { return };
        if v.reactivation.is_some() || self.quiet_until.is_some_and(|t| Instant::now() < t) {
            return;
        }
        if (u32::from(v.image.width()), u32::from(v.image.height())) == (w, h) {
            self.pending = None;
            return;
        }
        if v.phase.display_control_ready() == Some(true) {
            self.pending = None;
            self.quiet_until = Some(Instant::now() + Duration::from_millis(4000));
            if let Some(Ok(b)) = v.phase.encode_resize(w, h, Some(100), None) {
                o.write_slice(&b)
            }
        }
    }
    /// If the screen isn't being looked at (app in the background, another screen) the server stops sending images;
    /// when it comes back to the front it redraws everything.
    pub fn show(&mut self, on: bool) -> Vec<u8> {
        self.in_front = on;
        let mut o = WriteBuf::new();
        self.curtain(&mut o);
        o.into_inner()
    }
    fn curtain(&mut self, o: &mut WriteBuf) {
        let Phase::Open(v) = &mut self.phase else { return };
        if v.reactivation.is_some() || !v.redraw.1 || v.paused != self.in_front {
            return;
        }
        if let Ok(b) = v.phase.encode_suppress_output(self.in_front.then(|| (v.image.width(), v.image.height()))) {
            v.paused = !self.in_front;
            o.write_slice(&b)
        }
    }
    /// Events, three numbers each: [0 move x y] [1 press mouse-button] [2 release] [3 wheel amount] [4 press code] [5
    /// release code] [6 character].
    pub fn events(&mut self, e: &[i32]) -> Vec<u8> {
        let mut ops = vec![];
        for x in e.chunks_exact(3) {
            let (a, b) = (x[1], x[2]);
            let m = MouseButton::from_web_button(a as u8).unwrap_or(MouseButton::Left);
            match x[0] {
                0 => ops.push(Operation::MouseMove(MousePosition {
                    x: a.clamp(0, 65535) as u16,
                    y: b.clamp(0, 65535) as u16,
                })),
                1 => ops.push(Operation::MouseButtonPressed(m)),
                2 => ops.push(Operation::MouseButtonReleased(m)),
                3 => ops.push(Operation::WheelRotations(WheelRotations {
                    is_vertical: true,
                    rotation_units: a.clamp(-255, 255) as i16,
                })),
                4 => ops.push(Operation::KeyPressed(Scancode::from_u16(a as u16))),
                5 => ops.push(Operation::KeyReleased(Scancode::from_u16(a as u16))),
                6 => {
                    if let Some(c) = char::from_u32(a as u32) {
                        ops.push(Operation::UnicodeKeyPressed(c));
                        ops.push(Operation::UnicodeKeyReleased(c))
                    }
                }
                _ => {}
            }
        }
        let Phase::Open(v) = &mut self.phase else { return vec![] };
        if v.reactivation.is_some() {
            return vec![];
        }
        let l = self.keyboard.apply(ops);
        let mut o = vec![];
        if let Ok(u) = v.phase.process_fastpath_input(&mut v.image, &l) {
            for x in u {
                if let ActiveStageOutput::ResponseFrame(b) = x {
                    o.extend(b)
                }
            }
        }
        o
    }
    /// What has changed since the last time: [width, height, x, y, w, h, ARGB colours…]. Empty = nothing.
    pub fn changed(&mut self) -> Vec<i32> {
        let Phase::Open(v) = &self.phase else { return vec![] };
        let Some(r) = self.dirty.take() else { return vec![] };
        let (w, h) = (v.image.width(), v.image.height());
        if w == 0 || h == 0 {
            return vec![];
        }
        let (x, y, x1, y1) = (
            r.left.min(w - 1) as usize,
            r.top.min(h - 1) as usize,
            r.right.min(w - 1) as usize,
            r.bottom.min(h - 1) as usize,
        );
        if x1 < x || y1 < y {
            return vec![];
        }
        let mut o = Vec::with_capacity(6 + (x1 - x + 1) * (y1 - y + 1));
        o.extend([i32::from(w), i32::from(h), x as i32, y as i32, (x1 - x + 1) as i32, (y1 - y + 1) as i32]);
        let (d, s) = (v.image.data(), v.image.stride());
        for r in y..=y1 {
            o.extend(
                d[r * s + x * 4..r * s + (x1 + 1) * 4]
                    .chunks_exact(4)
                    .map(|c| i32::from_be_bytes([255, c[0], c[1], c[2]])),
            )
        }
        o
    }
    /// Final greeting, if the session is open.
    pub fn farewell(&mut self) -> Vec<u8> {
        if let Phase::Open(v) = &self.phase
            && let Ok(l) = v.phase.graceful_shutdown()
        {
            return l
                .into_iter()
                .filter_map(|x| if let ActiveStageOutput::ResponseFrame(b) = x { Some(b) } else { None })
                .flatten()
                .collect();
        }
        vec![]
    }
}
