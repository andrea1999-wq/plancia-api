//! Il desktop remoto contro un server RDP vero con accesso di rete (NLA), come Windows. PLANCIA_RDP=host:porta prova anche contro quello, fino alla prima immagine; con PLANCIA_RDP_MISURA=1 anche i cambi di misura e la pausa delle immagini (xrdp).
use ironrdp_server::{BitmapUpdate, Credentials, DesktopSize, DisplayContext, DisplayUpdate, KeyboardEvent, MouseEvent, PixelFormat, RdpServer, RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler, ServerResult, TlsIdentityCtx};
use motore::desktop::{Desktop, Esito};
use serde_json::json;
use std::{num::{NonZeroU16, NonZeroUsize}, sync::{Arc, Mutex}, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream, sync::mpsc, time::timeout};
use tokio_rustls::{TlsConnector, client::TlsStream, rustls::{self, DigitallySignedStruct, SignatureScheme, client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier}, crypto::ring, pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime}}};

struct Mano(Arc<Mutex<Vec<String>>>);
impl RdpServerInputHandler for Mano { fn keyboard(&mut self, e: KeyboardEvent) { self.0.lock().unwrap().push(format!("{e:?}")) } fn mouse(&mut self, e: MouseEvent) { self.0.lock().unwrap().push(format!("{e:?}")) } }
struct Vista { misura: DesktopSize, manda: Option<mpsc::UnboundedSender<DisplayUpdate>> }
struct Fila(mpsc::UnboundedReceiver<DisplayUpdate>);
#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Fila { async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> { Ok(self.0.recv().await) } }
#[async_trait::async_trait]
impl RdpServerDisplay for Vista {
    async fn size(&mut self) -> DesktopSize { self.misura }
    async fn updates(&mut self, _: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        let (t, r) = mpsc::unbounded_channel(); let (w, h) = (NonZeroU16::new(64).unwrap(), NonZeroU16::new(64).unwrap());
        t.send(DisplayUpdate::Bitmap(BitmapUpdate { x: 64, y: 128, width: w, height: h, format: PixelFormat::BgrA32, data: [0u8, 0, 200, 255].repeat(64 * 64).into(), stride: NonZeroUsize::new(256).unwrap() })).ok(); self.manda = Some(t); Ok(Box::new(Fila(r)))
    }
    fn request_layout(&mut self, l: ironrdp::displaycontrol::pdu::DisplayControlMonitorLayout) { let (w, h) = l.monitors()[0].dimensions(); self.misura = DesktopSize { width: w as u16, height: h as u16 }; if let Some(m) = &self.manda { m.send(DisplayUpdate::Resize(self.misura)).ok(); } }
}

#[derive(Debug)] struct Tutti;
impl ServerCertVerifier for Tutti {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> { Ok(ServerCertVerified::assertion()) }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { Ok(HandshakeSignatureValid::assertion()) }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { Ok(HandshakeSignatureValid::assertion()) }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { ring::default_provider().signature_verification_algorithms.supported_schemes() }
}
struct Filo { d: Desktop, s: TlsStream<TcpStream> }
impl Filo {
    async fn apri(dove: &str, utente: &str, password: &str) -> Result<Self, String> {
        let (mut d, ciao) = Desktop::nuovo(&json!({ "server": "prova", "utente": utente, "password": password, "larga": 800, "alta": 600 }))?;
        let mut t = TcpStream::connect(dove).await.unwrap(); t.write_all(&ciao).await.unwrap(); let mut h = [0u8; 4]; t.read_exact(&mut h).await.unwrap(); let mut b = vec![0; h[3] as usize]; b[..4].copy_from_slice(&h); t.read_exact(&mut b[4..]).await.unwrap();
        let c = rustls::ClientConfig::builder_with_provider(Arc::new(ring::default_provider())).with_safe_default_protocol_versions().unwrap().dangerous().with_custom_certificate_verifier(Arc::new(Tutti)).with_no_client_auth();
        let mut s = TlsConnector::from(Arc::new(c)).connect(ServerName::try_from("prova").unwrap(), t).await.unwrap(); let k = s.get_ref().1.peer_certificates().unwrap()[0].to_vec();
        match d.sicuro(&b, &k) { Esito::Finita(m) => return Err(m), Esito::Collega(o) | Esito::Aperta(o) => s.write_all(&o).await.unwrap() }
        let mut f = Self { d, s }; for _ in 0..200 { if f.passo().await? { return Ok(f) } } Err("non si apre".into())
    }
    async fn passo(&mut self) -> Result<bool, String> {
        // Pezzi piccoli e dispari: i messaggi arrivano spezzati come nella rete vera.
        let mut b = vec![0u8; 977]; let n = timeout(Duration::from_secs(10), self.s.read(&mut b)).await.map_err(|_| "silenzio".to_owned())?.map_err(|e| e.to_string())?; if n == 0 { return Err("chiuso dal server".into()) }
        match self.d.arrivo(&b[..n]) { Esito::Finita(m) => Err(m), Esito::Collega(o) => { self.s.write_all(&o).await.unwrap(); Ok(false) } Esito::Aperta(o) => { self.s.write_all(&o).await.unwrap(); Ok(true) } }
    }
}
async fn server() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let a = l.local_addr().unwrap(); drop(l); let visti = Arc::new(Mutex::new(vec![])); let v = visti.clone();
    std::thread::spawn(move || { let r = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap(); tokio::task::LocalSet::new().block_on(&r, async move {
        let c = rcgen::generate_simple_self_signed(vec!["prova".into()]).unwrap(); let (dir, k) = (CertificateDer::from(c.cert.der().to_vec()), PrivateKeyDer::Pkcs8(c.signing_key.serialize_der().into()));
        use x509_cert::der::Decode; let pub_key = x509_cert::Certificate::from_der(&dir).unwrap().tbs_certificate().subject_public_key_info().subject_public_key.as_bytes().unwrap().to_vec(); let i = TlsIdentityCtx { certs: vec![dir], priv_key: k, pub_key };
        let mut s = RdpServer::builder().with_addr(a).with_hybrid(i.make_acceptor().unwrap(), i.pub_key.clone()).with_input_handler(Mano(v)).with_display_handler(Vista { misura: DesktopSize { width: 800, height: 600 }, manda: None }).build();
        s.set_credentials(Some(Credentials { username: "anna".into(), password: "giusta".into(), domain: None })); s.run().await.unwrap();
    }) });
    tokio::time::sleep(Duration::from_millis(400)).await; (a.to_string(), visti)
}

#[tokio::test(flavor = "multi_thread")]
async fn windows_con_nla() {
    let (dove, visti) = server().await;
    let mut f = Filo::apri(&dove, "anna", "giusta").await.unwrap(); let mut foto = vec![0i32; 800 * 600];
    for _ in 0..200 { let c = f.d.cambiato(); if !c.is_empty() { assert_eq!((c[0], c[1]), (800, 600)); for r in 0..c[5] { for x in 0..c[4] { foto[((c[3] + r) * 800 + c[2] + x) as usize] = c[(6 + r * c[4] + x) as usize] } } } if (foto[160 * 800 + 96] >> 16 & 255) > 180 { break } f.passo().await.unwrap(); }
    let p = foto[160 * 800 + 96]; assert!((p >> 16 & 255) > 180 && (p >> 8 & 255) < 30 && (p & 255) < 30, "rosso al posto giusto: {p:x}"); assert_eq!(foto[10 * 800 + 10] & 0xffffff, 0, "fuori resta nero");
    let o = f.d.eventi(&[0, 100, 50, 1, 0, 0, 2, 0, 0, 4, 0x1c, 0, 5, 0x1c, 0, 6, 'è' as i32, 0]); assert!(!o.is_empty()); f.s.write_all(&o).await.unwrap();
    for _ in 0..50 { if visti.lock().unwrap().len() >= 7 { break } tokio::time::sleep(Duration::from_millis(50)).await } let v = visti.lock().unwrap().join(" | "); assert!(v.contains("100") && v.contains("232"), "{v}");
    let o = f.d.misura(1024, 700); f.s.write_all(&o).await.unwrap(); let mut misura = (0, 0); for _ in 0..200 { let c = f.d.cambiato(); if !c.is_empty() { misura = (c[0], c[1]) } if misura == (1024, 700) { break } f.passo().await.unwrap(); } assert_eq!(misura, (1024, 700));
}
#[tokio::test(flavor = "multi_thread")]
async fn password_sbagliata() { let (dove, _) = server().await; let e = Filo::apri(&dove, "anna", "sbagliata").await.err().unwrap(); assert!(e.contains("Password errata") || e.contains("Accesso rifiutato"), "{e}") }
#[tokio::test(flavor = "multi_thread")]
async fn server_dato() {
    let Ok(dove) = std::env::var("PLANCIA_RDP") else { return }; let chi = std::env::var("PLANCIA_RDP_MISURA").map_or("", |_| "x" /* con un utente xrdp salta la sua finestra di accesso, che sta ferma */); let mut f = Filo::apri(&dove, chi, chi).await.unwrap(); let mut colori = std::collections::HashSet::new();
    for _ in 0..3000 { let c = f.d.cambiato(); if c.len() > 6 { colori.extend(c[6..].iter().copied()) } if colori.len() > 8 { break } if f.passo().await.is_err() { break } }
    if colori.len() > 8 { if std::env::var("PLANCIA_RDP_MISURA").is_ok() { misure(&mut f).await } return } panic!("solo {} colori", colori.len())
}
/// Contro un xrdp vero: una misura, poi due attaccate (vale l'ultima), poi niente immagini finché non si torna a guardare.
async fn misure(f: &mut Filo) {
    let mut ora = (0, 0);
    for giro in [&[(1100, 700)][..], &[(1400, 900), (904, 640)], &[(1000, 760)]] {
        for &(w, h) in giro { let o = f.d.misura(w, h); f.s.write_all(&o).await.unwrap() } let vuole = *giro.last().unwrap();
        let t = std::time::Instant::now(); while ora != vuole { assert!(t.elapsed() < Duration::from_secs(12), "{ora:?} invece di {vuole:?}"); let o = f.d.misura(vuole.0, vuole.1); f.s.write_all(&o).await.unwrap(); if let Ok(r) = timeout(Duration::from_millis(100), f.passo()).await { r.unwrap(); } let c = f.d.cambiato(); if !c.is_empty() { ora = (c[0] as u32, c[1] as u32) } }
    }
    let conta = async |f: &mut Filo, ms| { let (t, mut n) = (std::time::Instant::now(), 0); while t.elapsed() < Duration::from_millis(ms) { if let Ok(r) = timeout(Duration::from_millis(100), f.passo()).await { r.unwrap(); n += 1 } } n };
    assert!(conta(f, 1500).await > 10, "sullo schermo remoto deve muoversi qualcosa");
    let o = f.d.mostra(false); f.s.write_all(&o).await.unwrap(); conta(f, 500).await; assert!(conta(f, 1500).await < 3, "immagini anche se nessuno guarda"); let o = f.d.mostra(true); f.s.write_all(&o).await.unwrap(); assert!(conta(f, 1500).await > 10, "immagini non riprese"); assert!(f.d.cambiato().len() > 6)
}
