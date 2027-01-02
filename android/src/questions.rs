//! Everything the app asks the engine for, except the terminal.
use base64::{Engine, engine::general_purpose::STANDARD};
use plancia_motore::{
    cert, i18n, risk, stepca, tr,
    vault::{self, Fail, Kdf, Unlocked},
    vpnconf,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn other_failure(e: impl std::fmt::Display) -> Fail {
    Fail::Other(e.to_string())
}
fn kdf(v: &Value) -> Result<Kdf, Fail> {
    serde_json::from_value(v.clone()).map_err(other_failure)
}
/// The key travels apart, in bytes: inside the JSON it would become text, and text in Java can't be erased.
fn unlocked(q: &Value, k: &[u8]) -> Result<Unlocked, Fail> {
    Ok(Unlocked::from_raw(k.try_into().map_err(|_| other_failure("chiave"))?, kdf(&q["kdf"])?))
}
fn items(v: &Value) -> Result<Vec<Value>, Fail> {
    v.as_array().cloned().ok_or_else(|| other_failure("voci"))
}

/// Bytes, in base64.
fn data(v: &Value, k: &str) -> Result<Vec<u8>, Fail> {
    STANDARD.decode(s(v, k)).map_err(other_failure)
}

fn run(q: &Value, k: &[u8]) -> Result<Value, Fail> {
    Ok(match s(q, "cosa") {
        "lingua" => {
            i18n::set(s(q, "codice"));
            json!(i18n::get())
        }
        // An Italian text in the chosen language: the same dictionary as the PC.
        "parole" => {
            let l: Vec<String> = items(&q["testi"])?.iter().map(|t| i18n::tr(t.as_str().unwrap_or(""), &[])).collect();
            json!(l)
        }
        // The whole dictionary in the chosen language. Empty in Italian: the texts are already the right ones.
        "dizionario" => json!(i18n::all()),
        "kdf" => serde_json::to_value(vault::parse(s(q, "file"))?.kdf).map_err(other_failure)?,
        "kdfNuovo" => serde_json::to_value(vault::new_kdf()?).map_err(other_failure)?,
        "debole" => json!(s(q, "password").chars().count() < 10 || vault::weak(s(q, "password"))),
        "apri" => json!(vault::unseal(&vault::parse(s(q, "file"))?, &unlocked(q, k)?)?),
        "sigilla" => json!(vault::seal(&items(&q["voci"])?, &unlocked(q, k)?)?),
        "unisci" => {
            let (a, b) = (items(&q["a"])?, items(&q["b"])?);
            let m = vault::merge(&[&a, &b]);
            json!({ "comeA": vault::same(&m, &a), "comeB": vault::same(&m, &b), "voci": m })
        }
        "rischio" => json!({ "rischio": risk::classify(s(q, "comando")), "nascosti": risk::hidden(s(q, "comando")) }),
        "wireguard" => vpnconf::parse_wg(s(q, "profilo"))
            .map(|w| json!({ "dns": !w.dns.is_empty(), "motore": vpnconf::for_phone(&w) }))
            .map_err(Fail::Other)?,
        "openvpn" => json!(
            vpnconf::clean_ovpn(s(q, "profilo"), |n| Err(tr!(
                "Il profilo usa un file di un'altra cartella: {0}. Copialo accanto al profilo",
                n
            )))
            .map_err(Fail::Other)?
            .config
        ),
        "stessoSito" => json!(vpnconf::same_site(s(q, "server"), s(q, "pagina"))),
        "headscale" => json!(
            vpnconf::headscale(s(q, "server"), s(q, "segreto"), s(q, "chiave"), s(q, "telefono"))
                .map_err(Fail::Other)?
        ),
        // The CAs that may answer for a server. The sessions arrive without passwords.
        "cas" => {
            let c = cert::among(&items(&q["ca"])?, &items(&q["sessioni"])?, &q["sessione"]);
            let keys: Vec<String> = c.keys.iter().map(|k| k.to_string()).collect();
            json!({ "chiavi": keys, "nomi": c.names, "incerta": c.unsure })
        }
        // Is a server's certificate valid for this key? null, or why not.
        "garante" => {
            let cas: Vec<_> = items(&q["cas"])?.iter().filter_map(|c| c.as_str()?.parse().ok()).collect();
            json!(cert::verdict(&data(q, "certificato")?, &data(q, "chiave")?, &cas, s(q, "host")).err())
        }
        // Without "chiave" it isn't checked whose it is.
        "certificato" => {
            let key = if q["chiave"].is_string() { Some(data(q, "chiave")?) } else { None };
            cert::for_key(s(q, "testo"), key.as_deref(), s(q, "nome")).map_err(Fail::Other)?
        }
        "ca" => {
            let (ca, question) = cert::host_ca(&q["voce"]).map_err(Fail::Other)?;
            json!({ "voce": ca, "domanda": question })
        }
        x if x.starts_with("stepca:") => step_ca(&x[7..], q, k).map_err(Fail::Other)?,
        x => return Err(other_failure(format!("domanda sconosciuta: {x}"))),
    })
}
/// Certificates from a step-ca. The app does the talking, here is everything that has to be decided or read.
fn step_ca(what: &str, q: &Value, k: &[u8]) -> Result<Value, String> {
    let (p, a, conf, url, body) = (&q["provisioner"], &q["accesso"], &q["ca"], s(q, "url"), s(q, "corpo"));
    let (name, user, status) = (s(q, "nome"), s(q, "utente"), q["stato"].as_u64().unwrap_or(0));
    Ok(match what {
        "ca" => json!({ "url": stepca::clean_url(url)?, "fingerprint": stepca::clean_fingerprint(s(q, "impronta"))? }),
        "voce" => stepca::entry(&q["voce"], q["nuova"] == true)?,
        "indirizzo" => stepca::target(url)?,
        "radice" => json!(STANDARD.encode(stepca::root(url, s(q, "impronta"), body)?)),
        "pagina" => stepca::page(url, status, s(q, "data"), body)?,
        // With the opened key of the provisioner apart, like the vault's.
        "gettone" => json!(stepca::token(k, conf, p, name, user)?),
        "richiesta" => json!(stepca::request(s(q, "gettone"), &data(q, "chiave")?, name, user)),
        "certificato" => stepca::signed(status, body, &data(q, "chiave")?, name, s(conf, "provisioner"))?,
        "fornitore" => stepca::provider(p),
        "accesso" => stepca::sign_in(p, &q["fornitore"], body)?,
        "ritorno" => match stepca::callback(&data(q, "testa")?, a) {
            (Some(Ok(code)), page) => json!({ "codice": code, "pagina": page }),
            (Some(Err(e)), page) => json!({ "errore": e, "pagina": page }),
            (None, page) => json!({ "pagina": page }),
        },
        "modulo" => json!(stepca::form(p, a, s(q, "codice"))),
        "identita" => stepca::id_token(a, body)?,
        "fallito" => json!(stepca::failed(s(q, "perche"))),
        x => return Err(format!("domanda sconosciuta: stepca:{x}")),
    })
}
/// Opens a provisioner's key with its password: 0 and the key, or 1 and the error in JSON.
pub fn open_provisioner(password: &[u8], jwe: &[u8]) -> Zeroizing<Vec<u8>> {
    let r = match (std::str::from_utf8(jwe), std::str::from_utf8(password)) {
        (Ok(j), Ok(p)) => stepca::open_key(j, p),
        _ => Err("la chiave non è testo"),
    };
    let (n, bytes) = match r {
        Ok(Some(k)) => (0, k),
        Ok(None) => (1, Zeroizing::new(json!({ "password": true, "errore": "" }).to_string())),
        Err(e) => (1, Zeroizing::new(json!({ "errore": e }).to_string())),
    };
    let mut v = Zeroizing::new(Vec::with_capacity(1 + bytes.len()));
    v.push(n);
    v.extend_from_slice(bytes.as_bytes());
    v
}
/// From the password to the key: 0 and its 32 bytes, or 1 and the error in JSON.
pub fn derive(password: &[u8], params: &[u8]) -> Zeroizing<Vec<u8>> {
    let r = std::str::from_utf8(password)
        .map_err(other_failure)
        .and_then(|p| vault::derive(p, &serde_json::from_slice(params).map_err(other_failure)?));
    Zeroizing::new(match r {
        Ok(u) => {
            let mut v = Vec::with_capacity(33);
            v.push(0);
            v.extend_from_slice(u.raw());
            v
        }
        Err(e) => {
            let mut v = vec![1];
            v.extend(failure(e));
            v
        }
    })
}
fn failure(e: Fail) -> Vec<u8> {
    match e {
        Fail::Password => json!({ "password": true, "errore": tr!("Password principale errata") }),
        Fail::Other(m) => json!({ "errore": m }),
    }
    .to_string()
    .into_bytes()
}
/// `k` = the vault's key, only to open it and seal it.
pub fn answer(q: &[u8], k: &[u8]) -> Zeroizing<Vec<u8>> {
    let r = serde_json::from_slice::<Value>(q).map_err(other_failure).and_then(|mut q| {
        let r = run(&q, k);
        vault::wipe(&mut q);
        r
    });
    Zeroizing::new(match r {
        Ok(v) => {
            let mut o = json!({ "ok": v });
            let t = o.to_string().into_bytes();
            vault::wipe(&mut o);
            t
        }
        Err(e) => failure(e),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ask_with_key(q: Value, k: &[u8]) -> Value {
        serde_json::from_slice(&answer(q.to_string().as_bytes(), k)).unwrap()
    }
    fn ask(q: Value) -> Value {
        ask_with_key(q, &[])
    }
    #[test]
    fn archive_round_trip() {
        let kdf = ask(json!({ "cosa": "kdfNuovo" }))["ok"].clone();
        let k = derive("cavallo blu tranquillo".as_bytes(), kdf.to_string().as_bytes());
        assert_eq!((k[0], k.len()), (0, 33));
        let k = &k[1..];
        let v = json!([{ "id": "1", "type": "session", "name": "Città 日本", "updatedAt": 5 }]);
        let f = ask_with_key(json!({ "cosa": "sigilla", "voci": v, "kdf": kdf }), k)["ok"].clone();
        assert_eq!(ask(json!({ "cosa": "kdf", "file": f }))["ok"], kdf);
        assert_eq!(ask_with_key(json!({ "cosa": "apri", "file": f, "kdf": kdf }), k)["ok"], v);
        assert_eq!(ask_with_key(json!({ "cosa": "apri", "file": f, "kdf": kdf }), &[7; 32])["password"], true);
        // Without a key, with a short one or with strange parameters nothing is opened and nothing is sealed.
        assert!(
            ask(json!({ "cosa": "sigilla", "voci": v, "kdf": kdf }))["errore"].is_string()
                && ask_with_key(json!({ "cosa": "apri", "file": f, "kdf": kdf }), &k[1..])["errore"].is_string()
        );
        assert_eq!((derive(b"x", b"{}")[0], derive(&[255], kdf.to_string().as_bytes())[0]), (1, 1));
        let b = json!([{ "id": "1", "type": "session", "name": "nuovo", "updatedAt": 9 }]);
        let m = ask(json!({ "cosa": "unisci", "a": v, "b": b }));
        assert_eq!((&m["ok"]["comeA"], &m["ok"]["comeB"], &m["ok"]["voci"]), (&json!(false), &json!(true), &b));
        assert!(
            ask(json!({ "cosa": "apri", "file": "x" }))["errore"].is_string()
                && ask(json!({ "cosa": "boh" }))["errore"].is_string()
        );
        assert!(serde_json::from_slice::<Value>(&answer(b"{", &[])).unwrap()["errore"].is_string());
    }
    #[test]
    fn risks() {
        assert_eq!(ask(json!({ "cosa": "rischio", "comando": "rm -rf /" }))["ok"]["rischio"], "pericoloso");
        assert_eq!(ask(json!({ "cosa": "rischio", "comando": "uptime" }))["ok"]["rischio"], "lettura")
    }
    #[test]
    fn certificates() {
        // Made with ssh-keygen: a user's certificate for "mario", without an end.
        const USER: &str = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAINPqtu0T66q2UrqT739qqSj2cy7gDC6uRNZMAYz/YATNAAAAIARRGZJs50qsSRzuBgPgiwSdK4ZWQZjGgR3Ts8gePMOgAAAAAAAAAAAAAAABAAAAAXgAAAAJAAAABW1hcmlvAAAAAAAAAAD//////////wAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAINZRhKV4joqRrOb8wD+hUkA0siz3rEEjxhDMnDV19TVbAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEBbgDK4gbQeu1/bpJgKCmkma++QDR8x/tDXLpEQpI1Io4j9WuuhCYSmSvrWoMGNFZgz+bfaOkt4w3QgWhLv7hQL";
        const CA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINZRhKV4joqRrOb8wD+hUkA0siz3rEEjxhDMnDV19TVb";
        let c = &ask(json!({ "cosa": "certificato", "testo": USER, "nome": "Chiave" }))["ok"];
        assert_eq!(
            (&c["tipo"], &c["nomi"], &c["fino"], &c["perche"]),
            (&json!("ssh-ed25519-cert-v01@openssh.com"), &json!("mario"), &json!(""), &Value::Null)
        );
        assert!(
            ask(json!({ "cosa": "certificato", "testo": USER, "chiave": "AAAA", "nome": "" }))["errore"].is_string()
        );
        let ca = json!({ "publicKey": CA, "hosts": "*.lan", "name": "", "folder": "" });
        let v = &ask(json!({ "cosa": "ca", "voce": ca }))["ok"];
        assert!(v["voce"]["name"] == "*.lan" && v["domanda"].as_str().unwrap().contains("SHA256:"));
        let srv = json!({ "id": "1", "kind": "ssh", "host": "srv.lan", "port": 22, "folder": "" });
        let c = &ask(json!({ "cosa": "cas", "ca": [v["voce"]], "sessioni": [srv], "sessione": srv }))["ok"];
        assert!(c["nomi"] == "*.lan" && c["incerta"].is_null() && c["chiavi"].as_array().unwrap().len() == 1);
        let why = ask(
            json!({ "cosa": "garante", "certificato": "AAAA", "chiave": "AAAA", "cas": c["chiavi"], "host": "srv.lan" }),
        );
        assert!(why["ok"].is_string())
    }
    #[test]
    fn step_ca() {
        let ca = ask(json!({ "cosa": "stepca:ca", "url": "ca.lan:9000", "impronta": "" }));
        assert_eq!(ca["ok"], json!({ "url": "https://ca.lan:9000", "fingerprint": "" }));
        let at = &ask(json!({ "cosa": "stepca:indirizzo", "url": "https://ca.lan:9000/root/ab" }))["ok"];
        assert_eq!(at, &json!({ "sito": "ca.lan:9000", "host": "ca.lan", "porta": 9000, "percorso": "/root/ab" }));
        let a = json!({ "stato": "s", "emittente": "" });
        let back =
            |t: &str| ask(json!({ "cosa": "stepca:ritorno", "testa": STANDARD.encode(t), "accesso": a }))["ok"].clone();
        assert_eq!(back("GET /?state=s&code=c HTTP/1.1\r\n\r\n")["codice"], "c");
        assert!(back("GET /?state=s&error=x HTTP/1.1\r\n\r\n")["errore"].is_string());
        assert!(back("GET /?code=c HTTP/1.1\r\n\r\n").get("codice").is_none());
        // Without a key no token; an odd answer is an error in words, never a panic.
        for what in ["gettone", "radice", "pagina", "accesso", "voce", "boh"] {
            assert!(ask(json!({ "cosa": format!("stepca:{what}") }))["errore"].is_string(), "{what}")
        }
        let r = open_provisioner(b"x", b"y");
        assert!(r[0] == 1 && serde_json::from_slice::<Value>(&r[1..]).unwrap()["password"].is_null())
    }
}
