//! The remote desktop against a real RDP server with network sign-in (NLA), like Windows. PLANCIA_RDP=host:port tests
//! against that one too, up to the first image; with PLANCIA_RDP_MISURA=1 also the changes of size and the pause of the
//! images (xrdp).
use ironrdp_server::{
    BitmapUpdate, Credentials, DesktopSize, DisplayContext, DisplayUpdate, KeyboardEvent, MouseEvent, PixelFormat,
    RdpServer, RdpServerDisplay, RdpServerDisplayUpdates, RdpServerInputHandler, ServerResult, TlsIdentityCtx,
};
use motore::desktop::{Desktop, StepResult};
use serde_json::json;
use std::{
    num::{NonZeroU16, NonZeroUsize},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    client::TlsStream,
    rustls::{
        self, DigitallySignedStruct, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::ring,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    },
};

struct Input(Arc<Mutex<Vec<String>>>);
impl RdpServerInputHandler for Input {
    fn keyboard(&mut self, e: KeyboardEvent) {
        self.0.lock().unwrap().push(format!("{e:?}"))
    }
    fn mouse(&mut self, e: MouseEvent) {
        self.0.lock().unwrap().push(format!("{e:?}"))
    }
}
struct Screen {
    size: DesktopSize,
    sender: Option<mpsc::UnboundedSender<DisplayUpdate>>,
}
struct Queue(mpsc::UnboundedReceiver<DisplayUpdate>);
#[async_trait::async_trait]
impl RdpServerDisplayUpdates for Queue {
    async fn next_update(&mut self) -> ServerResult<Option<DisplayUpdate>> {
        Ok(self.0.recv().await)
    }
}
#[async_trait::async_trait]
impl RdpServerDisplay for Screen {
    async fn size(&mut self) -> DesktopSize {
        self.size
    }
    async fn updates(&mut self, _: DisplayContext) -> ServerResult<Box<dyn RdpServerDisplayUpdates>> {
        let (t, r) = mpsc::unbounded_channel();
        let (w, h) = (NonZeroU16::new(64).unwrap(), NonZeroU16::new(64).unwrap());
        t.send(DisplayUpdate::Bitmap(BitmapUpdate {
            x: 64,
            y: 128,
            width: w,
            height: h,
            format: PixelFormat::BgrA32,
            data: [0u8, 0, 200, 255].repeat(64 * 64).into(),
            stride: NonZeroUsize::new(256).unwrap(),
        }))
        .ok();
        self.sender = Some(t);
        Ok(Box::new(Queue(r)))
    }
    fn request_layout(&mut self, l: ironrdp::displaycontrol::pdu::DisplayControlMonitorLayout) {
        let (w, h) = l.monitors()[0].dimensions();
        self.size = DesktopSize { width: w as u16, height: h as u16 };
        if let Some(m) = &self.sender {
            m.send(DisplayUpdate::Resize(self.size)).ok();
        }
    }
}

#[derive(Debug)]
struct AnyCertificate;
impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer,
        _: &[CertificateDer],
        _: &ServerName,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring::default_provider().signature_verification_algorithms.supported_schemes()
    }
}
struct Wire {
    d: Desktop,
    s: TlsStream<TcpStream>,
}
impl Wire {
    async fn open(address: &str, user: &str, password: &str) -> Result<Self, String> {
        let (mut d, hello) = Desktop::create(
            &json!({ "server": "prova", "utente": user, "password": password, "larga": 800, "alta": 600 }),
        )?;
        let mut t = TcpStream::connect(address).await.unwrap();
        t.write_all(&hello).await.unwrap();
        let mut h = [0u8; 4];
        t.read_exact(&mut h).await.unwrap();
        let mut b = vec![0; h[3] as usize];
        b[..4].copy_from_slice(&h);
        t.read_exact(&mut b[4..]).await.unwrap();
        let c = rustls::ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate))
            .with_no_client_auth();
        let mut s = TlsConnector::from(Arc::new(c)).connect(ServerName::try_from("prova").unwrap(), t).await.unwrap();
        let k = s.get_ref().1.peer_certificates().unwrap()[0].to_vec();
        match d.secure(&b, &k) {
            StepResult::Ended(m) => return Err(m),
            StepResult::Connecting(o) | StepResult::Open(o) => s.write_all(&o).await.unwrap(),
        }
        let mut f = Self { d, s };
        for _ in 0..200 {
            if f.step().await? {
                return Ok(f);
            }
        }
        Err("non si apre".into())
    }
    async fn step(&mut self) -> Result<bool, String> {
        // Small, odd pieces: messages arrive split up as in a real network.
        let mut b = vec![0u8; 977];
        let n = timeout(Duration::from_secs(10), self.s.read(&mut b))
            .await
            .map_err(|_| "silenzio".to_owned())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("chiuso dal server".into());
        }
        match self.d.receive(&b[..n]) {
            StepResult::Ended(m) => Err(m),
            StepResult::Connecting(o) => {
                self.s.write_all(&o).await.unwrap();
                Ok(false)
            }
            StepResult::Open(o) => {
                self.s.write_all(&o).await.unwrap();
                Ok(true)
            }
        }
    }
}
async fn server() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    drop(l);
    let seen = Arc::new(Mutex::new(vec![]));
    let v = seen.clone();
    std::thread::spawn(move || {
        let r = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        tokio::task::LocalSet::new().block_on(&r, async move {
            let c = rcgen::generate_simple_self_signed(vec!["prova".into()]).unwrap();
            let (dir, k) = (
                CertificateDer::from(c.cert.der().to_vec()),
                PrivateKeyDer::Pkcs8(c.signing_key.serialize_der().into()),
            );
            use x509_cert::der::Decode;
            let pub_key = x509_cert::Certificate::from_der(&dir)
                .unwrap()
                .tbs_certificate()
                .subject_public_key_info()
                .subject_public_key
                .as_bytes()
                .unwrap()
                .to_vec();
            let i = TlsIdentityCtx { certs: vec![dir], priv_key: k, pub_key };
            let mut s = RdpServer::builder()
                .with_addr(a)
                .with_hybrid(i.make_acceptor().unwrap(), i.pub_key.clone())
                .with_input_handler(Input(v))
                .with_display_handler(Screen { size: DesktopSize { width: 800, height: 600 }, sender: None })
                .build();
            s.set_credentials(Some(Credentials { username: "anna".into(), password: "giusta".into(), domain: None }));
            s.run().await.unwrap();
        })
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    (a.to_string(), seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn windows_with_nla() {
    let (address, seen) = server().await;
    let mut f = Wire::open(&address, "anna", "giusta").await.unwrap();
    let mut picture = vec![0i32; 800 * 600];
    for _ in 0..200 {
        let c = f.d.changed();
        if !c.is_empty() {
            assert_eq!((c[0], c[1]), (800, 600));
            for r in 0..c[5] {
                for x in 0..c[4] {
                    picture[((c[3] + r) * 800 + c[2] + x) as usize] = c[(6 + r * c[4] + x) as usize]
                }
            }
        }
        if (picture[160 * 800 + 96] >> 16 & 255) > 180 {
            break;
        }
        f.step().await.unwrap();
    }
    let p = picture[160 * 800 + 96];
    assert!((p >> 16 & 255) > 180 && (p >> 8 & 255) < 30 && (p & 255) < 30, "rosso al posto giusto: {p:x}");
    assert_eq!(picture[10 * 800 + 10] & 0xffffff, 0, "fuori resta nero");
    let o = f.d.events(&[0, 100, 50, 1, 0, 0, 2, 0, 0, 4, 0x1c, 0, 5, 0x1c, 0, 6, 'è' as i32, 0]);
    assert!(!o.is_empty());
    f.s.write_all(&o).await.unwrap();
    for _ in 0..50 {
        if seen.lock().unwrap().len() >= 7 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await
    }
    let v = seen.lock().unwrap().join(" | ");
    assert!(v.contains("100") && v.contains("232"), "{v}");
    let o = f.d.resize(1024, 700);
    f.s.write_all(&o).await.unwrap();
    let mut size = (0, 0);
    for _ in 0..200 {
        let c = f.d.changed();
        if !c.is_empty() {
            size = (c[0], c[1])
        }
        if size == (1024, 700) {
            break;
        }
        f.step().await.unwrap();
    }
    assert_eq!(size, (1024, 700));
}
#[tokio::test(flavor = "multi_thread")]
async fn wrong_password() {
    let (address, _) = server().await;
    let e = Wire::open(&address, "anna", "sbagliata").await.err().unwrap();
    assert!(e.contains("Password errata") || e.contains("Accesso rifiutato"), "{e}")
}
#[tokio::test(flavor = "multi_thread")]
async fn given_server() {
    let Ok(address) = std::env::var("PLANCIA_RDP") else { return };
    let login = std::env::var("PLANCIA_RDP_MISURA")
        .map_or("", |_| "x" /* with a user xrdp skips its sign-in window, which stands still */);
    let mut f = Wire::open(&address, login, login).await.unwrap();
    let mut colors = std::collections::HashSet::new();
    for _ in 0..3000 {
        let c = f.d.changed();
        if c.len() > 6 {
            colors.extend(c[6..].iter().copied())
        }
        if colors.len() > 8 {
            break;
        }
        if f.step().await.is_err() {
            break;
        }
    }
    if colors.len() > 8 {
        if std::env::var("PLANCIA_RDP_MISURA").is_ok() {
            resizing(&mut f).await
        }
        return;
    }
    panic!("solo {} colori", colors.len())
}
/// Against a real xrdp: one size, then two in a row (the last one counts), then no images until it is looked at again.
async fn resizing(f: &mut Wire) {
    let mut current = (0, 0);
    for round in [&[(1100, 700)][..], &[(1400, 900), (904, 640)], &[(1000, 760)]] {
        for &(w, h) in round {
            let o = f.d.resize(w, h);
            f.s.write_all(&o).await.unwrap()
        }
        let wanted = *round.last().unwrap();
        let t = std::time::Instant::now();
        while current != wanted {
            assert!(t.elapsed() < Duration::from_secs(12), "{current:?} invece di {wanted:?}");
            let o = f.d.resize(wanted.0, wanted.1);
            f.s.write_all(&o).await.unwrap();
            if let Ok(r) = timeout(Duration::from_millis(100), f.step()).await {
                r.unwrap();
            }
            let c = f.d.changed();
            if !c.is_empty() {
                current = (c[0] as u32, c[1] as u32)
            }
        }
    }
    let count = async |f: &mut Wire, ms| {
        let (t, mut n) = (std::time::Instant::now(), 0);
        while t.elapsed() < Duration::from_millis(ms) {
            if let Ok(r) = timeout(Duration::from_millis(100), f.step()).await {
                r.unwrap();
                n += 1
            }
        }
        n
    };
    assert!(count(f, 1500).await > 10, "sullo schermo remoto deve muoversi qualcosa");
    let o = f.d.show(false);
    f.s.write_all(&o).await.unwrap();
    count(f, 500).await;
    assert!(count(f, 1500).await < 3, "immagini anche se nessuno guarda");
    let o = f.d.show(true);
    f.s.write_all(&o).await.unwrap();
    assert!(count(f, 1500).await > 10, "immagini non riprese");
    assert!(f.d.changed().len() > 6)
}
