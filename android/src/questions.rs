//! Tutto quello che l'app chiede al motore, tranne il terminale.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use plancia_motore::{i18n, risk, tr, vault::{self, Fail, Kdf, Unlocked}, vpnconf};
use serde_json::{Value, json};

fn s<'a>(v: &'a Value, k: &str) -> &'a str { v[k].as_str().unwrap_or("") }
fn no(e: impl std::fmt::Display) -> Fail { Fail::Other(e.to_string()) }
fn kdf(v: &Value) -> Result<Kdf, Fail> { serde_json::from_value(v.clone()).map_err(no) }
fn chiave(q: &Value) -> Result<Unlocked, Fail> { let k: [u8; 32] = B64.decode(s(q, "chiave")).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| no("chiave"))?; Ok(Unlocked::from_raw(&k, kdf(&q["kdf"])?)) }
fn voci(v: &Value) -> Result<Vec<Value>, Fail> { v.as_array().cloned().ok_or_else(|| no("voci")) }

fn fai(q: &Value) -> Result<Value, Fail> {
    Ok(match s(q, "cosa") {
        "lingua" => { i18n::set(s(q, "codice")); json!(i18n::get()) }
        // Un testo italiano nella lingua scelta: lo stesso dizionario del PC.
        "parole" => { let l: Vec<String> = voci(&q["testi"])?.iter().map(|t| i18n::tr(t.as_str().unwrap_or(""), &[])).collect(); json!(l) }
        // Tutto il dizionario nella lingua scelta. Vuoto in italiano: i testi sono già quelli.
        "dizionario" => json!(i18n::tutti()),
        "kdf" => serde_json::to_value(vault::parse(s(q, "file"))?.kdf).map_err(no)?,
        "kdfNuovo" => serde_json::to_value(vault::new_kdf()?).map_err(no)?,
        "debole" => json!(s(q, "password").chars().count() < 10 || vault::weak(s(q, "password"))),
        "deriva" => json!(B64.encode(vault::derive(s(q, "password"), &kdf(&q["kdf"])?)?.raw())),
        "apri" => json!(vault::unseal(&vault::parse(s(q, "file"))?, &chiave(q)?)?),
        "sigilla" => json!(vault::seal(&voci(&q["voci"])?, &chiave(q)?)?),
        "unisci" => { let (a, b) = (voci(&q["a"])?, voci(&q["b"])?); let m = vault::merge(&[&a, &b]); json!({ "comeA": vault::same(&m, &a), "comeB": vault::same(&m, &b), "voci": m }) }
        "rischio" => json!({ "rischio": risk::classify(s(q, "comando")), "nascosti": risk::hidden(s(q, "comando")) }),
        "wireguard" => vpnconf::parse_wg(s(q, "profilo")).map(|w| json!({ "dns": !w.dns.is_empty(), "motore": vpnconf::telefono(&w) })).map_err(Fail::Other)?,
        "headscale" => json!(vpnconf::headscale(s(q, "server"), s(q, "segreto"), s(q, "chiave"), s(q, "telefono")).map_err(Fail::Other)?),
        x => return Err(no(format!("domanda sconosciuta: {x}"))),
    })
}
pub fn rispondi(q: &[u8]) -> Vec<u8> {
    let r = serde_json::from_slice::<Value>(q).map_err(no).and_then(|mut q| { let r = fai(&q); vault::wipe(&mut q); r });
    match r { Ok(v) => json!({ "ok": v }), Err(Fail::Password) => json!({ "password": true, "errore": tr!("Password principale errata") }), Err(Fail::Other(m)) => json!({ "errore": m }) }.to_string().into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn d(q: Value) -> Value { serde_json::from_slice(&rispondi(q.to_string().as_bytes())).unwrap() }
    #[test]
    fn archivio_andata_e_ritorno() {
        let kdf = d(json!({ "cosa": "kdfNuovo" }))["ok"].clone(); let k = d(json!({ "cosa": "deriva", "password": "cavallo blu tranquillo", "kdf": kdf }))["ok"].clone();
        let v = json!([{ "id": "1", "type": "session", "name": "Città 日本", "updatedAt": 5 }]); let f = d(json!({ "cosa": "sigilla", "voci": v, "chiave": k, "kdf": kdf }))["ok"].clone(); assert_eq!(d(json!({ "cosa": "kdf", "file": f }))["ok"], kdf);
        assert_eq!(d(json!({ "cosa": "apri", "file": f, "chiave": k, "kdf": kdf }))["ok"], v); let sbagliata = B64.encode([7u8; 32]); assert_eq!(d(json!({ "cosa": "apri", "file": f, "chiave": sbagliata, "kdf": kdf }))["password"], true);
        let b = json!([{ "id": "1", "type": "session", "name": "nuovo", "updatedAt": 9 }]); let m = d(json!({ "cosa": "unisci", "a": v, "b": b })); assert_eq!((&m["ok"]["comeA"], &m["ok"]["comeB"], &m["ok"]["voci"]), (&json!(false), &json!(true), &b));
        assert!(d(json!({ "cosa": "apri", "file": "x" }))["errore"].is_string() && d(json!({ "cosa": "boh" }))["errore"].is_string()); assert!(serde_json::from_slice::<Value>(&rispondi(b"{")).unwrap()["errore"].is_string());
    }
    #[test]
    fn rischi() { assert_eq!(d(json!({ "cosa": "rischio", "comando": "rm -rf /" }))["ok"]["rischio"], "pericoloso"); assert_eq!(d(json!({ "cosa": "rischio", "comando": "uptime" }))["ok"]["rischio"], "lettura") }
}
