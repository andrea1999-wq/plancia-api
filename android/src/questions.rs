//! Everything the app asks the engine for, except the terminal.
use plancia_motore::{
    i18n, risk, tr,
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
        x => return Err(other_failure(format!("domanda sconosciuta: {x}"))),
    })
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
}
