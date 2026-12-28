//! Tutto quello che l'app chiede al motore, tranne il terminale.
use plancia_motore::{i18n, risk, tr, vault::{self, Fail, Kdf, Unlocked}, vpnconf};
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn s<'a>(v: &'a Value, k: &str) -> &'a str { v[k].as_str().unwrap_or("") }
fn no(e: impl std::fmt::Display) -> Fail { Fail::Other(e.to_string()) }
fn kdf(v: &Value) -> Result<Kdf, Fail> { serde_json::from_value(v.clone()).map_err(no) }
/// La chiave viaggia a parte, in byte: dentro il JSON diventerebbe testo, e il testo in Java non si può cancellare.
fn chiave(q: &Value, k: &[u8]) -> Result<Unlocked, Fail> { Ok(Unlocked::from_raw(k.try_into().map_err(|_| no("chiave"))?, kdf(&q["kdf"])?)) }
fn voci(v: &Value) -> Result<Vec<Value>, Fail> { v.as_array().cloned().ok_or_else(|| no("voci")) }

fn fai(q: &Value, k: &[u8]) -> Result<Value, Fail> {
    Ok(match s(q, "cosa") {
        "lingua" => { i18n::set(s(q, "codice")); json!(i18n::get()) }
        // Un testo italiano nella lingua scelta: lo stesso dizionario del PC.
        "parole" => { let l: Vec<String> = voci(&q["testi"])?.iter().map(|t| i18n::tr(t.as_str().unwrap_or(""), &[])).collect(); json!(l) }
        // Tutto il dizionario nella lingua scelta. Vuoto in italiano: i testi sono già quelli.
        "dizionario" => json!(i18n::tutti()),
        "kdf" => serde_json::to_value(vault::parse(s(q, "file"))?.kdf).map_err(no)?,
        "kdfNuovo" => serde_json::to_value(vault::new_kdf()?).map_err(no)?,
        "debole" => json!(s(q, "password").chars().count() < 10 || vault::weak(s(q, "password"))),
        "apri" => json!(vault::unseal(&vault::parse(s(q, "file"))?, &chiave(q, k)?)?),
        "sigilla" => json!(vault::seal(&voci(&q["voci"])?, &chiave(q, k)?)?),
        "unisci" => { let (a, b) = (voci(&q["a"])?, voci(&q["b"])?); let m = vault::merge(&[&a, &b]); json!({ "comeA": vault::same(&m, &a), "comeB": vault::same(&m, &b), "voci": m }) }
        "rischio" => json!({ "rischio": risk::classify(s(q, "comando")), "nascosti": risk::hidden(s(q, "comando")) }),
        "wireguard" => vpnconf::parse_wg(s(q, "profilo")).map(|w| json!({ "dns": !w.dns.is_empty(), "motore": vpnconf::telefono(&w) })).map_err(Fail::Other)?,
        "openvpn" => json!(vpnconf::clean_ovpn(s(q, "profilo"), |n| Err(tr!("Il profilo usa un file di un'altra cartella: {0}. Copialo accanto al profilo", n))).map_err(Fail::Other)?.config),
        "stessoSito" => json!(vpnconf::same_site(s(q, "server"), s(q, "pagina"))),
        "headscale" => json!(vpnconf::headscale(s(q, "server"), s(q, "segreto"), s(q, "chiave"), s(q, "telefono")).map_err(Fail::Other)?),
        x => return Err(no(format!("domanda sconosciuta: {x}"))),
    })
}
/// Dalla password alla chiave: 0 e i suoi 32 byte, oppure 1 e l'errore in JSON.
pub fn deriva(password: &[u8], parametri: &[u8]) -> Zeroizing<Vec<u8>> {
    let r = std::str::from_utf8(password).map_err(no).and_then(|p| vault::derive(p, &serde_json::from_slice(parametri).map_err(no)?));
    Zeroizing::new(match r { Ok(u) => { let mut v = Vec::with_capacity(33); v.push(0); v.extend_from_slice(u.raw()); v } Err(e) => { let mut v = vec![1]; v.extend(male(e)); v } })
}
fn male(e: Fail) -> Vec<u8> { match e { Fail::Password => json!({ "password": true, "errore": tr!("Password principale errata") }), Fail::Other(m) => json!({ "errore": m }) }.to_string().into_bytes() }
/// `k` = la chiave dell'archivio, solo per aprirlo e sigillarlo.
pub fn rispondi(q: &[u8], k: &[u8]) -> Zeroizing<Vec<u8>> {
    let r = serde_json::from_slice::<Value>(q).map_err(no).and_then(|mut q| { let r = fai(&q, k); vault::wipe(&mut q); r });
    Zeroizing::new(match r { Ok(v) => { let mut o = json!({ "ok": v }); let t = o.to_string().into_bytes(); vault::wipe(&mut o); t } Err(e) => male(e) })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn con(q: Value, k: &[u8]) -> Value { serde_json::from_slice(&rispondi(q.to_string().as_bytes(), k)).unwrap() }
    fn d(q: Value) -> Value { con(q, &[]) }
    #[test]
    fn archivio_andata_e_ritorno() {
        let kdf = d(json!({ "cosa": "kdfNuovo" }))["ok"].clone(); let k = deriva("cavallo blu tranquillo".as_bytes(), kdf.to_string().as_bytes()); assert_eq!((k[0], k.len()), (0, 33)); let k = &k[1..];
        let v = json!([{ "id": "1", "type": "session", "name": "Città 日本", "updatedAt": 5 }]); let f = con(json!({ "cosa": "sigilla", "voci": v, "kdf": kdf }), k)["ok"].clone(); assert_eq!(d(json!({ "cosa": "kdf", "file": f }))["ok"], kdf);
        assert_eq!(con(json!({ "cosa": "apri", "file": f, "kdf": kdf }), k)["ok"], v); assert_eq!(con(json!({ "cosa": "apri", "file": f, "kdf": kdf }), &[7; 32])["password"], true);
        // Senza chiave, con una corta o con parametri strani non si apre e non si sigilla niente.
        assert!(d(json!({ "cosa": "sigilla", "voci": v, "kdf": kdf }))["errore"].is_string() && con(json!({ "cosa": "apri", "file": f, "kdf": kdf }), &k[1..])["errore"].is_string()); assert_eq!((deriva(b"x", b"{}")[0], deriva(&[255], kdf.to_string().as_bytes())[0]), (1, 1));
        let b = json!([{ "id": "1", "type": "session", "name": "nuovo", "updatedAt": 9 }]); let m = d(json!({ "cosa": "unisci", "a": v, "b": b })); assert_eq!((&m["ok"]["comeA"], &m["ok"]["comeB"], &m["ok"]["voci"]), (&json!(false), &json!(true), &b));
        assert!(d(json!({ "cosa": "apri", "file": "x" }))["errore"].is_string() && d(json!({ "cosa": "boh" }))["errore"].is_string()); assert!(serde_json::from_slice::<Value>(&rispondi(b"{", &[])).unwrap()["errore"].is_string());
    }
    #[test]
    fn rischi() { assert_eq!(d(json!({ "cosa": "rischio", "comando": "rm -rf /" }))["ok"]["rischio"], "pericoloso"); assert_eq!(d(json!({ "cosa": "rischio", "comando": "uptime" }))["ok"]["rischio"], "lettura") }
}
