//! OpenSSH certificates for the phone: the user's, next to a key, and those of the servers, signed by a CA.
//! The same rules as src-tauri/src/cert.rs of the PC.
use crate::{ident, risk::hidden, tr, vault};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use ssh_key::{Algorithm, Certificate, Fingerprint, HashAlg, PublicKey, public::KeyData};

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn inside(p: &str, g: &str) -> bool {
    p == g || p.strip_prefix(g).is_some_and(|r| r.starts_with('/'))
}

/// `*` and `?` as in OpenSSH.
fn like(pattern: &str, name: &str) -> bool {
    let chars = |t: &str| t.to_lowercase().chars().collect::<Vec<_>>();
    let (p, n) = (chars(pattern), chars(name));
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < n.len() {
        if p.get(i) == Some(&'*') {
            star = Some((i, j));
            i += 1
        } else if p.get(i).is_some_and(|c| *c == '?' || *c == n[j]) {
            i += 1;
            j += 1
        } else if let Some((s, t)) = star {
            star = Some((s, t + 1));
            i = s + 1;
            j = t + 1
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}
/// Comma list: a server counts with its address or as "[server]:port". A "!" that matches excludes it, whatever the
/// others say.
fn covers(list: &str, host: &str, port: u64) -> bool {
    let host = bare(host);
    let hit = |p: &str| like(p, host) || like(p, &format!("[{host}]:{port}"));
    let mut l = list.split(',').map(str::trim);
    l.clone().any(hit) && !l.any(|p| p.strip_prefix('!').is_some_and(hit))
}
/// An IPv6 address can be written with or without brackets.
pub fn bare(host: &str) -> &str {
    host.trim_matches(['[', ']'])
}

/// The CAs that may answer for a server.
#[derive(Clone, Default)]
pub struct Cas {
    pub keys: Vec<Fingerprint>,
    /// Their names, for the questions.
    pub names: String,
    /// Why a CA that covers this address doesn't count here.
    pub unsure: Option<String>,
}
pub fn among(cas: &[Value], sessions: &[Value], x: &Value) -> Cas {
    let mut found = Cas::default();
    for ca in cas {
        let Ok(key) = PublicKey::from_openssh(s(ca, "publicKey")) else { continue };
        let (name, group) = (s(ca, "name"), s(ca, "folder"));
        let counts = |y: &Value| group.is_empty() || inside(s(y, "folder"), group);
        if !counts(x) || !covers(s(ca, "hosts"), s(x, "host"), x["port"].as_u64().unwrap_or(22)) {
            continue;
        }
        if let Some(other) = ident::rival(sessions, x, counts) {
            found.unsure = Some(tr!(
                "La CA \"{0}\" qui non conta: lo stesso indirizzo è salvato anche in \"{1}\" e Plancia non sa quale dei due risponde. Se sono gruppi diversi, limita la CA a un gruppo.",
                name,
                other
            ));
            continue;
        }
        found.keys.push(key.fingerprint(HashAlg::Sha256));
        if !found.names.is_empty() {
            found.names += ", "
        }
        found.names += name
    }
    found
}

/// Is this the certificate of that server, signed by one of these CAs? Otherwise says why not. What it contains counts,
/// and is shown, only after the signature.
pub fn vouched(c: &Certificate, cas: &[Fingerprint], host: &str) -> Result<(), String> {
    if !cas.contains(&c.signature_key().fingerprint(HashAlg::Sha256)) {
        return Err(tr!("lo ha firmato un'altra CA"));
    }
    // At its own first second: so an expired one isn't mistaken for a forged one.
    if c.validate_at(c.valid_after(), cas).is_err() {
        return Err(tr!("la firma non è valida"));
    }
    if !c.cert_type().is_host()
        || !c.critical_options().is_empty()
        || c.signature().algorithm() == (Algorithm::Rsa { hash: None })
    {
        return Err(tr!("non rispetta le regole di OpenSSH"));
    }
    dates(c, host)?;
    if !c.valid_principals().iter().any(|p| like(p, bare(host))) {
        return Err(tr!("non è per questo indirizzo"));
    }
    Ok(())
}
fn day(t: u64) -> String {
    let t = i64::try_from(t).ok().and_then(|t| jiff::Timestamp::from_second(t).ok()).unwrap_or(jiff::Timestamp::MAX);
    jiff::ZonedDateTime::new(t, jiff::tz::TimeZone::system()).strftime("%Y-%m-%d %H:%M").to_string()
}
/// Expired or not yet valid, in words.
pub fn dates(c: &Certificate, name: &str) -> Result<(), String> {
    let now = vault::now() as u64 / 1000;
    if now < c.valid_after() {
        return Err(tr!("Il certificato \"{0}\" vale solo dal {1}: controlla data e ora", name, day(c.valid_after())));
    }
    if now >= c.valid_before() {
        return Err(tr!("Il certificato \"{0}\" è scaduto il {1}", name, day(c.valid_before())));
    }
    Ok(())
}
/// Why a server may have refused a certificate that hasn't expired.
fn refused(c: &Certificate, name: &str) -> String {
    let t = tr!("Il server non accetta il certificato \"{0}\", che vale per: {1}", name, names(c));
    if [c.public_key(), c.signature_key()].iter().any(|k| k.algorithm().as_str().contains("mldsa")) {
        return t + ". " + &tr!("Usa ML-DSA: i server meno recenti non lo conoscono");
    }
    t
}
/// Whom a certificate is valid for, short and clean: the names come from outside.
pub fn names(c: &Certificate) -> String {
    let good = |n: &&String| !n.is_empty() && !n.contains(char::is_whitespace) && !hidden(n);
    let l: Vec<&str> = c.valid_principals().iter().filter(good).take(5).map(String::as_str).collect();
    match brief(&l.join(", "), 100) {
        t if t.is_empty() => "-".into(),
        t if c.valid_principals().len() > 5 => t + "…",
        t => t,
    }
}
pub fn brief(t: &str, max: usize) -> String {
    t.chars().filter(|c| !c.is_control() && !hidden(&c.to_string())).take(max).collect()
}
/// A public key as SSH sends it.
pub fn blob(k: &KeyData) -> Vec<u8> {
    PublicKey::new(k.clone(), "").to_bytes().unwrap_or_default()
}

/// Reads a -cert.pub: a user certificate, and of this key if the key can be read.
fn read(text: &str, key: Option<&[u8]>) -> Result<Certificate, String> {
    let line = text.trim_start_matches('\u{feff}').trim_start().lines().next().unwrap_or("");
    let c = Certificate::from_openssh(line)
        .map_err(|_| tr!("Il file non è un certificato SSH: serve quello che finisce con -cert.pub"))?;
    if !c.cert_type().is_user() {
        return Err(tr!("Questo è il certificato di un server, non di un utente"));
    }
    if key.is_some_and(|k| k != blob(c.public_key())) {
        return Err(tr!("Il certificato è di un'altra chiave"));
    }
    Ok(c)
}
/// A user's certificate for the sign-in and for the page of the key: algorithm, bytes, names and end, why it can't be
/// used now, and what to say if a server refuses it.
pub fn for_key(text: &str, key: Option<&[u8]>, name: &str) -> Result<Value, String> {
    described(&read(text, key)?, name)
}
pub fn described(c: &Certificate, name: &str) -> Result<Value, String> {
    Ok(json!({
        "tipo": c.algorithm().to_certificate_type(),
        "dati": STANDARD.encode(c.to_bytes().map_err(|e| e.to_string())?),
        "testo": c.to_openssh().map_err(|e| e.to_string())?,
        "nomi": names(c),
        "fino": if c.valid_before() == u64::MAX { String::new() } else { day(c.valid_before()) },
        "perche": dates(c, name).err(),
        "scade": c.valid_before().min(i64::MAX as u64),
        "rifiutato": refused(c, name),
    }))
}

/// The verdict for a connection. The exchange was checked with `key`: the certificate has to vouch for exactly that one.
pub fn verdict(cert: &[u8], key: &[u8], cas: &[Fingerprint], host: &str) -> Result<(), String> {
    match Certificate::from_bytes(cert) {
        Ok(c) if blob(c.public_key()) == key => vouched(&c, cas, host),
        _ => Err(tr!("non rispetta le regole di OpenSSH")),
    }
}

/// A CA before it is saved, as host_ca_save on the PC: its fields, clean, and the question.
pub fn host_ca(v: &Value) -> Result<(Value, String), String> {
    let invalid = || tr!("Valore non valido");
    let text = |k: &str, max: usize| match s(v, k) {
        t if t.chars().count() <= max => Ok(t.trim()),
        _ => Err(invalid()),
    };
    let key = PublicKey::from_openssh(text("publicKey", 10000)?)
        .ok()
        .filter(|k| !k.key_data().is_certificate())
        .ok_or_else(|| tr!("Questa non è la chiave pubblica di una CA SSH"))?;
    let hosts = text("hosts", 2000)?;
    let hosts: Vec<&str> = hosts.split([',', ' ', '\t', '\n', '\r']).filter(|h| !h.is_empty()).collect();
    if hosts.iter().all(|h| h.starts_with('!')) {
        return Err(tr!("Scrivi per quali server vale la CA"));
    }
    let folder = text("folder", 500)?.split('/').map(str::trim).filter(|x| !x.is_empty()).collect::<Vec<_>>().join("/");
    let (hosts, name) = (hosts.join(", "), text("name", 500)?);
    if [&*hosts, &*folder, name].iter().any(|t| hidden(t)) {
        return Err(invalid());
    }
    let group = if folder.is_empty() { tr!("Tutti i gruppi") } else { folder.replace('/', " / ") };
    let question = tr!(
        "Impronta:\n{0}\n\nPlancia accetterà senza chiedere i server con un certificato di questa CA, se l'indirizzo è tra questi:\n{1}\n\nGruppo: {2}",
        key.fingerprint(HashAlg::Sha256),
        hosts,
        group
    );
    let ca = json!({
        "name": if name.is_empty() { &hosts } else { name },
        "publicKey": key.to_openssh().map_err(|e| e.to_string())?,
        "hosts": hosts,
        "folder": folder,
    });
    Ok((ca, question))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::{
        PrivateKey,
        certificate::{Builder, CertType},
        private::{Ed25519Keypair, MlDsa44Ed25519Keypair},
    };

    /// Another test changes the language for a moment: the German words count too.
    fn says(e: &str, words: &str) {
        assert!(words.split('|').any(|w| e.contains(w)), "{e}")
    }
    fn key(n: u8) -> PrivateKey {
        Ed25519Keypair::from_seed(&[n; 32]).into()
    }
    fn sent(n: u8) -> Vec<u8> {
        blob(key(n).public_key().key_data())
    }
    fn print(k: &PrivateKey) -> Fingerprint {
        k.public_key().fingerprint(HashAlg::Sha256)
    }
    fn now() -> u64 {
        vault::now() as u64 / 1000
    }
    /// Key 1 signed by key 9: names, seconds from now, and what a test wants to be different.
    fn signed(kind: CertType, names: &[&str], from: i64, to: i64, more: impl FnOnce(&mut Builder)) -> Certificate {
        let at = |t: i64| now().saturating_add_signed(t);
        let mut b = Builder::new([0; 16], key(1).public_key().clone(), at(from), at(to)).unwrap();
        b.cert_type(kind).unwrap().all_principals_valid().unwrap();
        for n in names {
            b.valid_principal(*n).unwrap();
        }
        more(&mut b);
        b.sign(&key(9)).unwrap()
    }
    fn server(names: &[&str]) -> Certificate {
        signed(CertType::Host, names, -60, 3600, |_| {})
    }
    fn user(from: i64, to: i64) -> Certificate {
        signed(CertType::User, &["mario"], from, to, |_| {})
    }

    #[test]
    fn refused_by_an_older_server() {
        let new: PrivateKey = MlDsa44Ed25519Keypair::from_seed(&[1; 64]).unwrap().into();
        let of = |k: &PrivateKey, ca: &PrivateKey| {
            let mut b = Builder::new([0; 16], k.public_key().clone(), 0, u64::MAX).unwrap();
            b.valid_principal("mario").unwrap();
            refused(&b.sign(ca).unwrap(), "chiave")
        };
        assert!(!of(&key(1), &key(9)).contains("ML-DSA"));
        assert!(of(&new, &key(9)).contains("mario. ") && of(&key(1), &new).contains("ML-DSA"))
    }
    #[test]
    fn patterns() {
        for (list, host, port, expected) in [
            ("*", "srv", 22, true),
            ("*.example.com", "a.b.Example.com", 22, true),
            ("*.example.com", "example.com", 22, false),
            ("10.0.0.?", "10.0.0.7", 22, true),
            ("10.0.0.?", "10.0.0.77", 22, false),
            ("a*b*c", "aXbYbZc", 22, true),
            ("a*b*c", "aXbYcZ", 22, false),
            ("**srv**", "srv", 22, true),
            ("other, srv", "srv", 2222, true),
            ("[srv]:2222", "srv", 2222, true),
            ("[srv]:2222", "srv", 22, false),
            ("*.example.com, !db.example.com", "web.example.com", 22, true),
            ("*.example.com, !db.example.com", "db.example.com", 2222, false),
            ("!db.example.com, *.example.com", "db.example.com", 22, false),
            ("!db.example.com", "web.example.com", 22, false),
            ("*, ![srv]:2222", "srv", 2222, false),
            ("fd00::*", "[fd00::1]", 22, true),
            ("[fd00::1]:2222", "fd00::1", 2222, true),
            ("", "srv", 22, false),
        ] {
            assert_eq!(covers(list, host, port), expected, "{list} con {host}:{port}")
        }
    }
    #[test]
    fn certificates_of_servers() {
        let ca = [print(&key(9))];
        let check = |c: &Certificate| vouched(c, &ca, "SRV.example.com");
        let forever = |after: u64, before: u64| {
            let mut b = Builder::new([0; 16], key(1).public_key().clone(), after, before).unwrap();
            b.cert_type(CertType::Host).unwrap().valid_principal("srv.example.com").unwrap();
            b.sign(&key(9)).unwrap()
        };
        assert_eq!(check(&server(&["other", "srv.example.com"])), Ok(()));
        assert_eq!(check(&server(&["*.example.com"])), Ok(()));
        assert_eq!(check(&forever(0, u64::MAX)), Ok(()));
        assert_eq!(vouched(&server(&["fd00::1"]), &ca, "[fd00::1]"), Ok(()));
        let wrong = |c: Certificate, words: &str| says(&check(&c).unwrap_err(), words);
        assert!(vouched(&server(&["srv.example.com"]), &[print(&key(8))], "srv.example.com").is_err());
        assert!(vouched(&server(&["srv.example.com"]), &[], "srv.example.com").is_err());
        wrong(server(&["example.com"]), "indirizzo|Adresse");
        // OpenSSH read an empty list as "anyone" for years.
        wrong(server(&[]), "indirizzo|Adresse");
        wrong(signed(CertType::Host, &["srv.example.com"], -60, -1, |_| {}), "scaduto|abgelaufen");
        wrong(signed(CertType::Host, &["srv.example.com"], 60, 3600, |_| {}), "vale solo dal|gilt erst");
        // Beyond the dates that can be written.
        wrong(forever(u64::MAX - 1, u64::MAX), "vale solo dal|gilt erst");
        wrong(signed(CertType::User, &["srv.example.com"], -60, 3600, |_| {}), "regole|Regeln");
        let option = |b: &mut Builder| _ = b.critical_option("force-command", "x").unwrap();
        wrong(signed(CertType::Host, &["srv.example.com"], -60, 3600, option), "regole|Regeln");
        // Expired and forged: it has to say forged, what it contains isn't worth anything.
        let mut b = signed(CertType::Host, &["srv.example.com"], -60, -1, |_| {}).to_bytes().unwrap();
        *b.last_mut().unwrap() ^= 1;
        wrong(Certificate::from_bytes(&b).unwrap(), "la firma|Signatur");
    }
    /// Made with ssh-keygen -s ca -t ssh-rsa -h -n srv.example.com: everything is right except SHA-1.
    #[test]
    fn signed_with_sha1() {
        let c = Certificate::from_openssh("ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAINoFTe8rCg5idZgXsT37ERjo0LzIo9EScUHdm04CmD6wAAAAIGbhFm1pEXfeI59+UrzlpeWP4m7yDNIxwktx7iLSHQ8SAAAAAAAAAAAAAAACAAAAAXQAAAATAAAAD3Nydi5leGFtcGxlLmNvbQAAAAAAAAAA//////////8AAAAAAAAAAAAAAAAAAAEXAAAAB3NzaC1yc2EAAAADAQABAAABAQCrKiMq5CSdmz1xyvLEwLfAiQL4GgB8sMizGkY9dgsdsyJPvlmHTTxeRzVeOWgbBQ9D1C289IOLN0+du+87IZrHcONe9AegDyd/Y034SP+ve9hyvWwlQt77RwwqVbgtuGv2yLPfjhySrpnVtQO1CIgRKAwKY5EGS4WLFORIUtXeALyyYiV9hMf500Ss4gvfRwYvgPixSy/eV3o8GV6o/ewRMfN8MNu1dKH6U8pqhL0t5Cg+i+6cwV7QhP9pg9x5n2T03jjDfR9HhK3/5pERzjOBttsMpQ50VnpTEw0G8gDoIcfMb4Dkgl6WtzP8m4Zl/WjY19gDbuLhn0+nNfx14Ao3AAABDwAAAAdzc2gtcnNhAAABAFVHI7gVMK1jrgH5meeErH6AScT+LeXLvBqU5Hr8rYCZqLIGEHAh9SSXvr1yWHwXwXm5qziT5CUN9nr/INztm6jhU0LMJpdK/qYuCgdn6LBaPZarxANgEU2MvpcgWmF3NRLif40vZomsSNvbNYqYzojLxcejcl0MvL67ijvQKphnS19M6Ee/EQ2mrXFpVianETWlorrZs8hh+ZYXm29+J98DzTZDOLsCtkSPp8N0k3NgyLQMaHVVd3QI8/W45gTSatZLXo4oO/aRIOrSnErzIWL3Xr109M8d8A8Z3eLOxQLkDQM+68HJP0yFJJqNJVsp0XOFpRHr/eQ7tsxMUP07i5Y=").unwrap();
        let ca = [c.signature_key().fingerprint(HashAlg::Sha256)];
        assert!(c.validate_at(now(), &ca).is_ok());
        says(&vouched(&c, &ca, "srv.example.com").unwrap_err(), "regole|Regeln")
    }
    #[test]
    fn certificates_of_keys() {
        let t = user(-60, 60).to_openssh().unwrap();
        for text in [t.clone(), format!("\u{feff}{t}\r\n"), format!("\r\n  {t} mario@pc\r\n"), format!("{t}\n{t}\n")] {
            assert!(read(&text, Some(&sent(1))).is_ok(), "{text:?}")
        }
        assert!(read(&t, None).is_ok());
        says(&read(&t, Some(&sent(2))).unwrap_err(), "un'altra chiave|anderen Schlüssel");
        let own = key(1).public_key().to_openssh().unwrap();
        for text in ["", "x", &own] {
            says(&read(text, None).unwrap_err(), "-cert.pub")
        }
        says(&read(&server(&["srv"]).to_openssh().unwrap(), None).unwrap_err(), "di un server|eines Servers");

        let v = for_key(&t, Some(&sent(1)), "chiave").unwrap();
        assert_eq!((&v["tipo"], &v["nomi"]), (&json!("ssh-ed25519-cert-v01@openssh.com"), &json!("mario")));
        assert!(v["perche"].is_null() && v["fino"].as_str().unwrap().len() == 16);
        assert_eq!(for_key(v["testo"].as_str().unwrap(), None, "chiave").unwrap(), v);
        let old = for_key(&user(-60, -1).to_openssh().unwrap(), None, "chiave").unwrap();
        says(old["perche"].as_str().unwrap(), "scaduto|abgelaufen");
        let early = for_key(&user(60, 90).to_openssh().unwrap(), None, "chiave").unwrap();
        says(early["perche"].as_str().unwrap(), "vale solo dal|gilt erst")
    }
    #[test]
    fn only_for_the_key_of_the_exchange() {
        let (c, ca) = (server(&["srv"]).to_bytes().unwrap(), [print(&key(9))]);
        assert_eq!(verdict(&c, &sent(1), &ca, "srv"), Ok(()));
        for (cert, k) in
            [(&c[..], sent(2)), (&c, vec![]), (&c[..c.len() - 1], sent(1)), (&[], sent(1)), (&sent(1), sent(1))]
        {
            says(&verdict(cert, &k, &ca, "srv").unwrap_err(), "regole|Regeln")
        }
        let user = signed(CertType::User, &["srv"], -60, 3600, |_| {}).to_bytes().unwrap();
        says(&verdict(&user, &sent(1), &ca, "srv").unwrap_err(), "regole|Regeln")
    }
    /// For a throwaway key.
    struct Sevens;
    impl ssh_key::rand_core::TryRng for Sevens {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(7)
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(7)
        }
        fn try_fill_bytes(&mut self, b: &mut [u8]) -> Result<(), Self::Error> {
            b.fill(7);
            Ok(())
        }
    }
    impl ssh_key::rand_core::TryCryptoRng for Sevens {}
    #[test]
    fn a_ca_with_a_post_quantum_key() {
        let ca = PrivateKey::random(&mut Sevens, Algorithm::MlDsa44Ed25519).unwrap();
        let mut b = Builder::new([0; 16], key(1).public_key().clone(), 0, u64::MAX).unwrap();
        b.cert_type(CertType::Host).unwrap().valid_principal("srv").unwrap();
        let mut c = b.sign(&ca).unwrap().to_bytes().unwrap();
        assert_eq!(verdict(&c, &sent(1), &[print(&ca)], "srv"), Ok(()));
        *c.last_mut().unwrap() ^= 1;
        says(&verdict(&c, &sent(1), &[print(&ca)], "srv").unwrap_err(), "la firma|Signatur")
    }
    #[test]
    fn a_ca_to_save() {
        let line = key(9).public_key().to_openssh().unwrap();
        let ca = |key: &str, hosts: &str, name: &str| {
            host_ca(&json!({ "publicKey": key, "hosts": hosts, "name": name, "folder": " A / /Web " }))
        };
        let (v, question) = ca(&format!(" {line}\n"), "*.lan,\n 10.0.0.*  !db.lan", "").unwrap();
        assert_eq!(
            v,
            json!({ "name": "*.lan, 10.0.0.*, !db.lan", "publicKey": line, "hosts": "*.lan, 10.0.0.*, !db.lan", "folder": "A/Web" })
        );
        assert!(question.contains(&print(&key(9)).to_string()) && question.contains("A / Web"));
        for (k, hosts, name) in [
            ("", "*", ""),
            ("ssh-ed25519 AAAA", "*", ""),
            (&*server(&["srv"]).to_openssh().unwrap(), "*", ""),
            (&*line, "", ""),
            (&*line, "!db.lan", ""),
            (&*line, "*", "a\u{202e}b"),
            (&*line, &*"x".repeat(2001), ""),
        ] {
            assert!(ca(k, hosts, name).is_err(), "{k:.30} {hosts:.30} {name}")
        }
    }
    #[test]
    fn short_names() {
        assert_eq!(names(&server(&["root", "two words", "a\u{202e}b", "line\nbreak", "mario"])), "root, mario");
        assert_eq!(names(&server(&[])), "-");
        let l: Vec<String> = (0..200).map(|i| format!("n{i}")).collect();
        assert_eq!(names(&server(&l.iter().map(String::as_str).collect::<Vec<_>>())), "n0, n1, n2, n3, n4…");
        assert_eq!(names(&server(&[&"x".repeat(5000)])).len(), 100);
        assert_eq!(brief("pc\u{200b}\r\n di mario", 100), "pc di mario")
    }
    #[test]
    fn whose_word_counts() {
        let x = |id: &str, folder: &str| json!({ "id": id, "name": id, "kind": "ssh", "host": "10.0.0.1", "port": 22, "folder": folder });
        let ca = |folder: &str, hosts: &str| json!({ "name": "CA", "publicKey": key(9).public_key().to_openssh().unwrap(), "folder": folder, "hosts": hosts });
        let (a, b) = (x("a", "A/Web"), x("b", "B"));
        let both = [a.clone(), b.clone()];
        let c = among(&[ca("", "10.*")], &both[..1], &a);
        assert_eq!((c.keys, &*c.names, c.unsure), (vec![print(&key(9))], "CA", None));
        assert!(among(&[ca("", "192.168.*")], &both, &a).names.is_empty());
        // Two customers at one address: a CA for everyone says nothing, one for a customer only answers for theirs.
        let c = among(&[ca("", "10.*")], &both, &a);
        assert!(c.keys.is_empty() && c.names.is_empty() && c.unsure.unwrap().contains("\"B / b\""));
        let c = among(&[ca("A", "10.*")], &both, &a);
        assert!(c.keys.len() == 1 && c.unsure.is_none());
        let c = among(&[ca("A", "10.*")], &both, &b);
        assert!(c.keys.is_empty() && c.unsure.is_none())
    }
}
