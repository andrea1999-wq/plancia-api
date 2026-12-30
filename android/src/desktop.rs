//! Desktop remoto di Windows (RDP). Il motore non apre connessioni: riceve i byte già in chiaro dal TLS dell'app e dice quali mandare.
use ironrdp::{
    connector::{self, ClientConnector, ClientConnectorState, ConnectorError, ConnectorErrorKind, ConnectorResult, Credentials, DesktopSize, Sequence, ServerName, connection_activation::{ConnectionActivationSequence, ConnectionActivationState}, credssp::{CredsspAuth, CredsspSequence}, sspi},
    displaycontrol::client::DisplayControlClient,
    dvc::DrdynvcClient,
    graphics::image_processing::PixelFormat,
    input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations},
    pdu::{Action, WriteBuf, gcc, geometry::{InclusiveRectangle, Rectangle}, nego, rdp::{capability_sets::{self, client_codecs_capabilities}, client_info::{PerformanceFlags, TimezoneInfo}}},
    session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput, GracefulDisconnectReason, image::DecodedImage},
};
use plancia_motore::{tr, x224};
use serde_json::Value;
use std::time::{Duration, Instant};
use x509_cert::der::{Decode, Reader, SliceReader};

/// Oltre questa misura un messaggio del server non è credibile.
const TROPPO: usize = 32 << 20;

enum Fase {
    /// Il saluto è partito: si aspetta che l'app faccia il TLS.
    Saluto(Box<ClientConnector>),
    Accesso(Box<ClientConnector>, Box<CredsspSequence>),
    Collega(Box<ClientConnector>),
    Aperta(Box<Vivo>),
    Finita,
}
struct Vivo { fase: ActiveStage, immagine: DecodedImage, fabbrica: connector::connection_activation::ConnectionActivationFactory, riparte: Option<Box<ConnectionActivationSequence>>, ridisegna: (bool, bool), /** Il server non manda immagini. */ fermo: bool }

pub struct Desktop { fase: Fase, server: String, buf: Vec<u8>, tasti: Database, sporco: Option<InclusiveRectangle>, attesa: Option<(u32, u32)>, /** Prima di allora niente altre misure. */ calma: Option<Instant>, /** Lo schermo si sta guardando. */ davanti: bool, ordine: x224::Restart }
/// Cosa è successo dopo un passo: byte da mandare al server, oppure la fine con il perché.
pub enum Esito { Collega(Vec<u8>), Aperta(Vec<u8>), Finita(String) }

#[expect(deprecated, reason = "Config vuole tutti i campi")]
fn config(q: &Value) -> connector::Config {
    let t = |k: &str| q[k].as_str().unwrap_or("").to_owned(); let n = |k: &str, d: u64| q[k].as_u64().unwrap_or(d).clamp(200, 8192) as u16;
    connector::Config {
        credentials: Credentials::UsernamePassword { username: t("utente"), password: t("password") }, domain: Some(t("dominio")).filter(|d| !d.is_empty()),
        enable_tls: true, enable_credssp: true, enable_standard_rdp_security: false,
        keyboard_type: gcc::KeyboardType::IBM_ENHANCED, keyboard_subtype: 0, keyboard_layout: 0x409, keyboard_functional_keys_count: 12, connection_type: gcc::ConnectionType::Lan, ime_file_name: String::new(), dig_product_id: String::new(),
        desktop_size: DesktopSize { width: n("larga", 1280) & !1, height: n("alta", 800) }, monitor_layout: None,
        bitmap: Some(connector::BitmapConfig { lossy_compression: true, color_depth: 32, codecs: client_codecs_capabilities(&[]).unwrap_or_default(), drawing_orders: false }),
        client_build: x224::BUILD, client_name: "Plancia".into(), client_dir: "C:\\Windows\\System32\\mstscax.dll".into(), platform: capability_sets::MajorPlatformType::ANDROID,
        // Il puntatore non si disegna: sul telefono si tocca.
        enable_server_pointer: false, pointer_software_rendering: false,
        request_data: None, autologon: !t("utente").is_empty(), enable_audio_playback: false, audio_playback_mode: None, enable_audio_capture: false, redirect_multiple_audio_devices: false, compression_type: None, multitransport_flags: None, support_dyn_vc_gfx_protocol: false, rdp_version: gcc::RdpVersion::V5_PLUS,
        performance_flags: PerformanceFlags::DISABLE_WALLPAPER | PerformanceFlags::DISABLE_FULLWINDOWDRAG | PerformanceFlags::DISABLE_MENUANIMATIONS | PerformanceFlags::ENABLE_FONT_SMOOTHING,
        desktop_scale_factor: 0, desktop_physical_size: None, desktop_orientation: None, device_scale_factor: None, monitor_extended_layout: None, relative_mouse_input: false, hardware_id: None, license_cache: None, timezone_info: TimezoneInfo::default(), dynamic_time_zone: None,
        alternate_shell: String::new(), work_dir: String::new(), remote_application_mode: false, rail_support_level: capability_sets::RailSupportLevel::empty(),
    }
}
/// La chiave pubblica dentro il certificato: l'accesso di rete (NLA) la lega alla password, così un server in mezzo non può usarla.
fn chiave(cert: &[u8]) -> Option<Vec<u8>> {
    let mut r = SliceReader::new(cert).ok()?; let c = x509_cert::Certificate::decode(&mut r).ok()?; let _ = r.is_finished();
    c.tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().map(<[u8]>::to_vec)
}
fn spiega(e: &ConnectorError, accesso: bool) -> String {
    use nego::FailureCode as F;
    match e.kind() {
        ConnectorErrorKind::AccessDenied => tr!("L'utente non ha il permesso di collegarsi in Desktop remoto"),
        ConnectorErrorKind::Credssp(x) => match x.nstatus { Some(sspi::credssp::NStatusCode::WRONG_PASSWORD) => tr!("Password errata"), _ => tr!("Accesso rifiutato: controlla utente, password e dominio") },
        ConnectorErrorKind::Negotiation(f) if matches!(f.code(), F::SSL_NOT_ALLOWED_BY_SERVER | F::SSL_CERT_NOT_ON_SERVER) => tr!("Il server offre solo la vecchia sicurezza RDP senza TLS: attiva TLS o NLA sul server"),
        ConnectorErrorKind::Negotiation(_) => tr!("Il server non accetta il tipo di sicurezza proposto"),
        _ if accesso => tr!("Accesso rifiutato: controlla utente, password e dominio"),
        _ => tr!("Connessione RDP non riuscita"),
    }
}
/// xrdp chiede la licenza con una chiave RSA di facciata, un po' più corta dei 512 bit che dichiara, e IronRDP la rifiuta. La risposta non la legge nessuno
/// e viaggia già dentro il TLS: basta che la chiave abbia la lunghezza dichiarata.
fn licenza_xrdp(p: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    const RSA: &[u8] = b"RSA1\x48\0\0\0\0\x02\0\0"; let Some(i) = p.windows(RSA.len()).position(|w| w == RSA).map(|i| i + 83) else { return p.into() };
    if p.get(i).is_none_or(|b| b & 0x80 != 0) { return p.into() } let mut v = p.to_vec(); v[i] |= 0x80; v.into()
}
fn unione(a: Option<InclusiveRectangle>, b: InclusiveRectangle) -> InclusiveRectangle { match a { Some(a) => a.union(&b), None => b } }

impl Desktop {
    /// Restituisce anche il primo saluto, da mandare prima del TLS.
    pub fn nuovo(q: &Value) -> Result<(Self, Vec<u8>), String> {
        // L'indirizzo del telefono finisce al server ma non serve a niente: non si dà quello vero.
        let mut c = ClientConnector::new(config(q), ([127, 0, 0, 1], 0).into()).with_static_channel(DrdynvcClient::new().with_dynamic_channel(DisplayControlClient::new(|_| Ok(vec![]))));
        let mut o = WriteBuf::new(); c.step_no_input(&mut o).map_err(|e| spiega(&e, false))?;
        Ok((Self { fase: Fase::Saluto(Box::new(c)), server: q["server"].as_str().unwrap_or("").to_owned(), buf: vec![], tasti: Database::new(), sporco: None, attesa: None, calma: None, davanti: true, ordine: x224::Restart::default() }, x224::anonymous(o.filled())))
    }
    /// Risposta al saluto e certificato del server, a TLS fatto. Senza certificato il server ha rifiutato.
    pub fn sicuro(&mut self, risposta: &[u8], cert: &[u8]) -> Esito { let r = self.fai_sicuro(risposta, cert); self.esito(r) }
    /// Byte arrivati dal server.
    pub fn arrivo(&mut self, dati: &[u8]) -> Esito { if matches!(self.fase, Fase::Collega(_) | Fase::Aperta(_)) { let v = self.ordine.push(dati); self.buf.extend(v) } else { self.buf.extend_from_slice(dati) } let r = if self.buf.len() > TROPPO { Err(tr!("Connessione interrotta")) } else { self.gira() }; self.esito(r) }
    fn esito(&mut self, r: Result<Vec<u8>, String>) -> Esito {
        match r { Err(m) => { self.fase = Fase::Finita; self.buf = vec![]; Esito::Finita(m) } Ok(o) if matches!(self.fase, Fase::Aperta(_)) => Esito::Aperta(o), Ok(o) => Esito::Collega(o) }
    }
    fn fai_sicuro(&mut self, risposta: &[u8], cert: &[u8]) -> Result<Vec<u8>, String> {
        let Fase::Saluto(mut c) = std::mem::replace(&mut self.fase, Fase::Finita) else { return Err(tr!("Connessione interrotta")) };
        let mut o = WriteBuf::new(); c.step(risposta, None, &mut o).map_err(|e| spiega(&e, false))?; if !c.should_perform_security_upgrade() || cert.is_empty() { return Err(tr!("Il server ha rifiutato il tipo di sicurezza richiesto")) }
        c.mark_security_upgrade_as_done();
        if !c.should_perform_credssp() { self.fase = Fase::Collega(c); self.passi(&mut o)?; return Ok(o.into_inner()) }
        let k = chiave(cert).ok_or_else(|| tr!("Risposta RDP non valida"))?;
        // Solo NTLM: Kerberos vorrebbe parlare con il controller di dominio, che dal telefono di solito non si raggiunge.
        let (mut s, primo) = CredsspSequence::init_for_connector(&c, ServerName::new(self.server.clone()), k, CredsspAuth::Ntlm).map_err(|e| spiega(&e, true))?;
        Self::accesso(&mut s, primo, &mut o).map_err(|e| spiega(&e, true))?; self.fase = Fase::Accesso(c, Box::new(s)); Ok(o.into_inner())
    }
    fn accesso(s: &mut CredsspSequence, r: sspi::credssp::TsRequest, o: &mut WriteBuf) -> ConnectorResult<()> {
        let x = s.process_ts_request(r).resolve_to_result().map_err(|e| ConnectorError::new("CredSSP", ConnectorErrorKind::Credssp(e)))?; s.handle_process_result(x, o).map(|_| ())
    }
    /// Passi che non aspettano niente dal server.
    fn passi(&mut self, o: &mut WriteBuf) -> Result<(), String> {
        loop {
            let Fase::Collega(c) = &mut self.fase else { return Ok(()) };
            if matches!(c.state, ClientConnectorState::Connected { .. } | ClientConnectorState::Redirected { .. }) { return self.apri() }
            if c.should_perform_multitransport() { c.skip_multitransport(o).map_err(|e| spiega(&e, false))?; continue }
            if c.next_pdu_hint().is_some() { return Ok(()) } c.step_no_input(o).map_err(|e| spiega(&e, false))?;
        }
    }
    fn apri(&mut self) -> Result<(), String> {
        let Fase::Collega(mut c) = std::mem::replace(&mut self.fase, Fase::Finita) else { return Ok(()) };
        let Some(connector::ConnectionOutcome::Connected(r)) = c.state.take_outcome() else { return Err(tr!("Il server vuole mandarti su un altro computer: collegati direttamente a quello")) };
        let fase = ActiveStageBuilder { static_channels: r.static_channels, user_channel_id: r.user_channel_id, io_channel_id: r.io_channel_id, message_channel_id: r.message_channel_id, share_id: r.share_id, compression_type: r.compression_type, enable_server_pointer: r.enable_server_pointer, pointer_software_rendering: r.pointer_software_rendering }.build();
        let d = r.desktop_size; self.fase = Fase::Aperta(Box::new(Vivo { fase, immagine: DecodedImage::new(PixelFormat::RgbA32, d.width, d.height), fabbrica: r.activation_factory, riparte: None, ridisegna: (r.refresh_rect_support, r.suppress_output_support), fermo: false })); self.tutto(); Ok(())
    }
    fn tutto(&mut self) { if let Fase::Aperta(v) = &self.fase { let (w, h) = (v.immagine.width(), v.immagine.height()); if w > 0 && h > 0 { self.sporco = Some(InclusiveRectangle { left: 0, top: 0, right: w - 1, bottom: h - 1 }) } } }

    fn gira(&mut self) -> Result<Vec<u8>, String> {
        let mut o = WriteBuf::new(); let mut da = 0;
        loop {
            let b = &self.buf[da..]; if b.is_empty() { break }
            let rotto = |_| tr!("Risposta RDP non valida");
            let n = match &self.fase {
                Fase::Accesso(_, s) => s.next_pdu_hint().map(|h| h.find_size(b)).transpose().map_err(rotto)?.flatten().map(|x| x.1),
                Fase::Collega(c) => c.next_pdu_hint().map(|h| h.find_size(b)).transpose().map_err(rotto)?.flatten().map(|x| x.1),
                Fase::Aperta(_) => ironrdp::pdu::find_size(b).map_err(rotto)?.map(|p| p.length),
                Fase::Saluto(_) | Fase::Finita => return Err(tr!("Connessione interrotta")),
            };
            let Some(n) = n else { break }; if n == 0 { return Err(tr!("Risposta RDP non valida")) } if b.len() < n { break }
            let pezzo = self.buf[da..da + n].to_vec(); da += n; self.pezzo(&pezzo, &mut o)?;
        }
        self.buf.drain(..da); self.chiedi_misura(&mut o); self.tenda(&mut o); Ok(o.into_inner())
    }
    fn pezzo(&mut self, p: &[u8], o: &mut WriteBuf) -> Result<(), String> {
        match &mut self.fase {
            Fase::Accesso(c, s) => {
                let r = (|| -> ConnectorResult<()> { if let Some(r) = s.decode_server_message(p)? { Self::accesso(s, r, o)? } Ok(()) })(); r.map_err(|e| spiega(&e, true))?;
                if s.next_pdu_hint().is_none() { c.mark_credssp_as_done(); let Fase::Accesso(c, _) = std::mem::replace(&mut self.fase, Fase::Finita) else { return Ok(()) }; self.fase = Fase::Collega(c); self.passi(o)? }
                Ok(())
            }
            Fase::Collega(c) => { c.step(&licenza_xrdp(p), None, o).map_err(|e| spiega(&e, false))?; self.passi(o) }
            Fase::Aperta(v) => { let tutto = Self::vivo(v, p, o, &mut self.sporco)?; if tutto { self.calma = Some(Instant::now() + Duration::from_millis(1000)); self.tutto() } Ok(()) }
            _ => Ok(()),
        }
    }
    /// Vero = il desktop ha cambiato misura.
    fn vivo(v: &mut Vivo, p: &[u8], o: &mut WriteBuf, sporco: &mut Option<InclusiveRectangle>) -> Result<bool, String> {
        let caduta = |_| tr!("Connessione interrotta");
        if let Some(r) = &mut v.riparte {
            // Prima della nuova attivazione può arrivare ancora un'immagine vecchia: si butta.
            if p[0] != 3 { return Ok(false) }
            r.step(p, None, o).map_err(|e| spiega(&e, false))?;
            while !matches!(r.connection_activation_state(), ConnectionActivationState::Finalized { .. }) && r.next_pdu_hint().is_none() { r.step_no_input(o).map_err(|e| spiega(&e, false))?; }
            let ConnectionActivationState::Finalized { desktop_size: d, share_id, enable_server_pointer, pointer_software_rendering, static_channel_chunk_size, .. } = r.connection_activation_state() else { return Ok(false) };
            let ok = v.fase.reactivate(r.io_channel_id(), r.user_channel_id(), share_id, enable_server_pointer, pointer_software_rendering, static_channel_chunk_size); if !ok { return Err(tr!("Risposta RDP non valida")) }
            v.immagine = DecodedImage::new(PixelFormat::RgbA32, d.width, d.height); v.riparte = None; v.fermo = false; return Ok(true);
        }
        let azione = Action::from_fp_output_header(p[0]).map_err(|_| tr!("Risposta RDP non valida"))?;
        for u in v.fase.process(&mut v.immagine, azione, p, None).map_err(|_| tr!("Connessione interrotta"))? {
            match u {
                ActiveStageOutput::ResponseFrame(b) => o.write_slice(&b),
                ActiveStageOutput::GraphicsUpdate(r) => *sporco = Some(unione(sporco.take(), r)),
                ActiveStageOutput::DeactivateAll => v.riparte = Some(Box::new(v.fabbrica.create())),
                ActiveStageOutput::Terminate(GracefulDisconnectReason::Other(m)) => { let m = m.trim().to_owned(); return Err(if m.is_empty() { tr!("Sessione terminata") } else { m }) }
                ActiveStageOutput::Terminate(_) => return Err(tr!("Sessione terminata")),
                _ => {}
            }
        }
        if v.fase.take_bitmap_recovery_request() { for b in v.fase.request_full_redraw(v.immagine.width(), v.immagine.height(), v.ridisegna.0, v.ridisegna.1).map_err(caduta)? { o.write_slice(&b) } }
        Ok(false)
    }

    /// Nuova misura: parte appena il server è pronto a riceverla. Chi non la sa cambiare la ignora.
    /// Una per volta: se la seconda arriva prima che la prima sia sullo schermo, xrdp 0.9 perde la memoria condivisa con il desktop e chiude la sessione.
    pub fn misura(&mut self, w: u32, h: u32) -> Vec<u8> { self.attesa = Some((w.clamp(200, 8192) & !1, h.clamp(200, 8192))); let mut o = WriteBuf::new(); self.chiedi_misura(&mut o); o.into_inner() }
    fn chiedi_misura(&mut self, o: &mut WriteBuf) {
        let (Fase::Aperta(v), Some((w, h))) = (&mut self.fase, self.attesa) else { return }; if v.riparte.is_some() || self.calma.is_some_and(|t| Instant::now() < t) { return }
        if (u32::from(v.immagine.width()), u32::from(v.immagine.height())) == (w, h) { self.attesa = None; return }
        if v.fase.display_control_ready() == Some(true) { self.attesa = None; self.calma = Some(Instant::now() + Duration::from_millis(4000)); if let Some(Ok(b)) = v.fase.encode_resize(w, h, Some(100), None) { o.write_slice(&b) } }
    }
    /// Se lo schermo non si guarda (app dietro, altra schermata) il server smette di mandare immagini; tornando davanti lo ridisegna tutto.
    pub fn mostra(&mut self, si: bool) -> Vec<u8> { self.davanti = si; let mut o = WriteBuf::new(); self.tenda(&mut o); o.into_inner() }
    fn tenda(&mut self, o: &mut WriteBuf) {
        let Fase::Aperta(v) = &mut self.fase else { return }; if v.riparte.is_some() || !v.ridisegna.1 || v.fermo != self.davanti { return }
        if let Ok(b) = v.fase.encode_suppress_output(self.davanti.then(|| (v.immagine.width(), v.immagine.height()))) { v.fermo = !self.davanti; o.write_slice(&b) }
    }
    /// Eventi, tre numeri ciascuno: [0 muovi x y] [1 premi tasto-mouse] [2 lascia] [3 rotella quanto] [4 premi codice] [5 lascia codice] [6 carattere].
    pub fn eventi(&mut self, e: &[i32]) -> Vec<u8> {
        let mut ops = vec![];
        for x in e.chunks_exact(3) {
            let (a, b) = (x[1], x[2]); let m = MouseButton::from_web_button(a as u8).unwrap_or(MouseButton::Left);
            match x[0] {
                0 => ops.push(Operation::MouseMove(MousePosition { x: a.clamp(0, 65535) as u16, y: b.clamp(0, 65535) as u16 })), 1 => ops.push(Operation::MouseButtonPressed(m)), 2 => ops.push(Operation::MouseButtonReleased(m)),
                3 => ops.push(Operation::WheelRotations(WheelRotations { is_vertical: true, rotation_units: a.clamp(-255, 255) as i16 })), 4 => ops.push(Operation::KeyPressed(Scancode::from_u16(a as u16))), 5 => ops.push(Operation::KeyReleased(Scancode::from_u16(a as u16))),
                6 => if let Some(c) = char::from_u32(a as u32) { ops.push(Operation::UnicodeKeyPressed(c)); ops.push(Operation::UnicodeKeyReleased(c)) }, _ => {}
            }
        }
        let Fase::Aperta(v) = &mut self.fase else { return vec![] }; if v.riparte.is_some() { return vec![] }
        let l = self.tasti.apply(ops); let mut o = vec![]; if let Ok(u) = v.fase.process_fastpath_input(&mut v.immagine, &l) { for x in u { if let ActiveStageOutput::ResponseFrame(b) = x { o.extend(b) } } } o
    }
    /// Quello che è cambiato dall'ultima volta: [larga, alta, x, y, w, h, colori ARGB…]. Vuoto = niente.
    pub fn cambiato(&mut self) -> Vec<i32> {
        let Fase::Aperta(v) = &self.fase else { return vec![] }; let Some(r) = self.sporco.take() else { return vec![] }; let (w, h) = (v.immagine.width(), v.immagine.height()); if w == 0 || h == 0 { return vec![] }
        let (x, y, x1, y1) = (r.left.min(w - 1) as usize, r.top.min(h - 1) as usize, r.right.min(w - 1) as usize, r.bottom.min(h - 1) as usize); if x1 < x || y1 < y { return vec![] }
        let mut o = Vec::with_capacity(6 + (x1 - x + 1) * (y1 - y + 1)); o.extend([i32::from(w), i32::from(h), x as i32, y as i32, (x1 - x + 1) as i32, (y1 - y + 1) as i32]); let (d, s) = (v.immagine.data(), v.immagine.stride());
        for r in y..=y1 { o.extend(d[r * s + x * 4..r * s + (x1 + 1) * 4].chunks_exact(4).map(|c| i32::from_be_bytes([255, c[0], c[1], c[2]]))) } o
    }
    /// Saluto finale, se la sessione è aperta.
    pub fn saluta(&mut self) -> Vec<u8> { if let Fase::Aperta(v) = &self.fase && let Ok(l) = v.fase.graceful_shutdown() { return l.into_iter().filter_map(|x| if let ActiveStageOutput::ResponseFrame(b) = x { Some(b) } else { None }).flatten().collect() } vec![] }
}
