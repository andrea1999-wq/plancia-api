//! Short-lived SSH certificates from a step-ca server, for the phone: with a provisioner's password (JWK) or in the
//! browser (OIDC). The same rules as src-tauri/src/stepca.rs of the PC. There is no network here: the app sends what it
//! gets from these functions and brings back the answers.
use crate::{cert, risk::hidden, tr, vault};
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
    aes::{
        Aes128,
        cipher::{BlockDecrypt, generic_array::GenericArray},
    },
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
use p256::ecdsa::signature::Signer;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ssh_key::{Certificate, LineEnding, PrivateKey, private::Ed25519Keypair};
use url::Url;
use zeroize::Zeroizing;

type E<T> = Result<T, String>;

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn now() -> u64 {
    vault::now() as u64 / 1000
}

// ---------- The CA ----------
/// Only https, without what doesn't belong in an address. It has to be the one in the CA's configuration: the tokens are
/// made out to it.
pub fn clean_url(t: &str) -> E<String> {
    let t = if t.contains("://") { t.into() } else { format!("https://{t}") };
    Url::parse(&t)
        .ok()
        .filter(|u| u.scheme() == "https" && u.username().is_empty() && u.password().is_none())
        .filter(|u| u.query().is_none() && u.fragment().is_none() && u.host_str().is_some())
        .map(|u| u.as_str().trim_end_matches('/').into())
        .ok_or_else(|| tr!("L'indirizzo della CA deve iniziare con https://"))
}
pub fn clean_fingerprint(t: &str) -> E<String> {
    let t: String = t.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect::<String>().to_lowercase();
    if !t.is_empty() && (t.len() != 64 || !t.bytes().all(|c| c.is_ascii_hexdigit())) {
        return Err(tr!("L'impronta deve avere 64 cifre esadecimali"));
    }
    Ok(t)
}
/// Host, and port if it isn't the usual one.
pub fn site(url: &str) -> String {
    let Ok(u) = Url::parse(url) else { return String::new() };
    u.host_str().unwrap_or("").to_string() + &u.port().map_or(String::new(), |p| format!(":{p}"))
}
/// Where a request goes: the app has no second parser that could read the address in another way.
pub fn target(url: &str) -> E<Value> {
    let u = Url::parse(url).ok().filter(|u| u.scheme() == "https").ok_or_else(|| failed("no_https"))?;
    let path = u.path().to_string() + &u.query().map_or(String::new(), |q| format!("?{q}"));
    Ok(json!({ "sito": site(url), "host": u.host_str(), "porta": u.port_or_known_default(), "percorso": path }))
}
/// Can Plancia use this provisioner for SSH certificates?
fn usable(p: &Value) -> bool {
    let name = s(p, "name");
    let kind = match s(p, "type") {
        "JWK" => p["encryptedKey"].is_string(),
        "OIDC" => p["clientID"].is_string() && p["configurationEndpoint"].is_string(),
        _ => false,
    };
    // In our questions a line break could pass off as text of ours.
    let good = !name.is_empty() && name.len() <= 200 && !hidden(name) && !name.contains(char::is_control);
    kind && good && p["claims"]["enableSSHCA"] != false
}
/// The root certificate (DER) in the answer to /root/fingerprint. It comes from someone still unknown: it has to match.
pub fn root(url: &str, fp: &str, body: &str) -> E<Vec<u8>> {
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    let der = STANDARD.decode(s(&v, "ca").lines().filter(|l| !l.starts_with("-----")).collect::<String>()).ok();
    der.filter(|d| format!("{:x}", Sha256::digest(d)) == fp).ok_or_else(|| {
        tr!(
            "Quella che risponde su {0} non è la CA con questa impronta. Forse sei in un'altra rete e risponde un altro computer. Se la CA è stata rifatta, chiedi la nuova impronta a chi la gestisce.",
            site(url)
        )
    })
}
/// A page of the provisioners: those that can be used, and the address of the next page.
pub fn page(url: &str, status: u64, date: &str, body: &str) -> E<Value> {
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    let Some(l) = v["provisioners"].as_array().filter(|_| status == 200) else {
        return Err(tr!("Su {0} non risponde una CA step-ca", site(url)));
    };
    // The CA accepts one minute, and to whoever is refused it doesn't say that this is why.
    let date = jiff::fmt::rfc2822::parse(date).ok().map(|d| d.timestamp().as_second());
    if date.is_some_and(|d| d.abs_diff(now() as i64) > 60) {
        return Err(tr!("L'ora del telefono e quella della CA non vanno d'accordo: correggi l'ora"));
    }
    let l: Vec<&Value> = l.iter().filter(|p| usable(p)).collect();
    let mut next = String::new();
    if !s(&v, "nextCursor").is_empty() {
        let mut u = Url::parse(&format!("{url}/provisioners?limit=100")).map_err(|e| e.to_string())?;
        u.query_pairs_mut().append_pair("cursor", s(&v, "nextCursor"));
        next = u.into();
    }
    Ok(json!({ "voci": l, "altra": next }))
}
/// The question to /ssh/sign, for a public key as SSH sends it.
pub fn request(ott: &str, key: &[u8], name: &str, user: &str) -> String {
    json!({
        "publicKey": STANDARD.encode(key),
        "ott": ott,
        "certType": "user",
        "keyID": name,
        "principals": [user],
    })
    .to_string()
}
/// The answer of /ssh/sign: a certificate that fits, or `rifiuto`, why not, and `detto`, what the CA wrote.
pub fn signed(status: u64, body: &str, key: &[u8], name: &str, provisioner: &str) -> E<Value> {
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    // The answer to a refused token is always the same, whatever the reason.
    if status == 401 {
        return Err(tr!(
            "La CA ha rifiutato la richiesta. Controlla l'indirizzo e che il provisioner {0} possa firmare certificati SSH. Il motivo preciso è nel registro della CA.",
            provisioner
        ));
    }
    if status != 201 {
        let why = tr!("La CA ha rifiutato la richiesta ({0})", status);
        return Ok(json!({ "rifiuto": why, "detto": cert::brief(s(&v, "message"), 200) }));
    }
    let c = STANDARD
        .decode(s(&v, "crt"))
        .ok()
        .and_then(|b| Certificate::from_bytes(&b).ok())
        .filter(|c| c.cert_type().is_user() && cert::blob(c.public_key()) == key)
        .ok_or_else(|| tr!("La CA ha mandato un certificato che non va bene per questa chiave"))?;
    cert::dates(&c, name)?;
    cert::described(&c, name)
}
/// The fields to save, as step_ca_save on the PC. A new entry gets a key made here, which is worth nothing without
/// certificates: older versions try it and are refused. The password is there only if it changes; `null` = forget it.
pub fn entry(v: &Value, new: bool) -> E<Value> {
    let text = |k: &str, max: usize| match s(v, k) {
        t if t.chars().count() <= max => Ok(t.trim()),
        _ => Err(tr!("Valore non valido")),
    };
    let (provisioner, name) = (text("provisioner", 200)?, text("name", 200)?);
    if provisioner.is_empty() || [provisioner, name].iter().any(|t| hidden(t) || t.contains(char::is_control)) {
        return Err(tr!("Valore non valido"));
    }
    let mut n = json!({
        "name": if name.is_empty() { provisioner } else { name },
        "stepCa": {
            "url": clean_url(text("url", 500)?)?,
            "fingerprint": clean_fingerprint(text("fingerprint", 500)?)?,
            "provisioner": provisioner,
        },
    });
    match &v["password"] {
        Value::Null => (),
        Value::String(p) if p.is_empty() => n["password"] = Value::Null,
        Value::String(p) if p.chars().count() <= 500 => n["password"] = json!(p),
        _ => return Err(tr!("Valore non valido")),
    }
    if new {
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&vault::random::<32>()?));
        n["privateKey"] = json!(*key.to_openssh(LineEnding::LF).map_err(|e| e.to_string())?)
    }
    Ok(n)
}

// ---------- With the password ----------
/// Opens an encryptedKey (JWE, PBES2-HS256+A128KW and A256GCM). `None` = wrong password.
pub fn open_key(jwe: &str, password: &str) -> Result<Option<Zeroizing<String>>, &'static str> {
    let parts: Vec<&str> = jwe.split('.').collect();
    let [head, wrapped, iv, text, tag] = parts[..] else { return Err("la chiave non è un JWE") };
    let un = |t: &str| B64.decode(t).map_err(|_| "la chiave non è base64");
    let h: Value = serde_json::from_slice(&un(head)?).unwrap_or_default();
    if h["alg"] != "PBES2-HS256+A128KW" || h["enc"] != "A256GCM" {
        return Err("cifratura della chiave sconosciuta");
    }
    // The number comes from the CA: without a limit it could keep the phone busy for hours.
    let rounds = h["p2c"].as_u64().filter(|n| (1..=1_000_000).contains(n)).ok_or("troppi giri per aprire la chiave")?;
    let salt = [b"PBES2-HS256+A128KW\0", &un(s(&h, "p2s"))?[..]].concat();
    let mut kek = Zeroizing::new([0; 16]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, rounds as u32, &mut *kek);
    let (iv, data) = (un(iv)?, [un(text)?, un(tag)?].concat());
    let Some(cek) = unwrap(&kek, &un(wrapped)?) else { return Ok(None) };
    if iv.len() != 12 || cek.len() != 32 {
        return Err("misure della chiave sbagliate");
    }
    Aes256Gcm::new_from_slice(&cek)
        .ok()
        .and_then(|c| c.decrypt(Nonce::from_slice(&iv), Payload { msg: &data, aad: head.as_bytes() }).ok())
        .and_then(|b| String::from_utf8(b).ok())
        .map(|t| Some(Zeroizing::new(t)))
        .ok_or("chiave rovinata")
}
/// AES key wrap, RFC 3394. With the wrong key the known bytes at the beginning don't come out.
fn unwrap(kek: &[u8; 16], c: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let n = (c.len() / 8).checked_sub(1).filter(|n| *n > 0 && c.len() % 8 == 0)?;
    let k = Aes128::new(GenericArray::from_slice(kek));
    let (mut a, mut r) = (u64::from_be_bytes(c[..8].try_into().ok()?), Zeroizing::new(c[8..].to_vec()));
    for t in (1..=6 * n).rev() {
        let i = (t - 1) % n * 8;
        let mut b = *GenericArray::from_slice(&[&(a ^ t as u64).to_be_bytes()[..], &r[i..i + 8]].concat());
        k.decrypt_block(&mut b);
        a = u64::from_be_bytes(b[..8].try_into().ok()?);
        r[i..i + 8].copy_from_slice(&b[8..])
    }
    (a == 0xa6a6_a6a6_a6a6_a6a6).then_some(r)
}
/// `aud` comes only from the saved address, never from what the CA answers: a token that ends up at the wrong CA is
/// worth nothing at the right one. Without `iat`: a CA that has just restarted refuses the tokens it finds older.
fn claims(conf: &Value, name: &str, user: &str, id: &str) -> Value {
    json!({
        "iss": conf["provisioner"],
        "aud": format!("{}/1.0/ssh/sign", s(conf, "url")),
        "sub": name,
        "nbf": now(),
        "exp": now() + 300,
        "jti": id,
        "step": { "ssh": { "certType": "user", "keyID": name, "principals": [user], "validAfter": "", "validBefore": "" } },
    })
}
#[derive(Deserialize)]
struct Jwk<'a> {
    alg: &'a str,
    d: &'a str,
    x: &'a str,
    #[serde(default)]
    y: &'a str,
}
/// One-time token (JWT), with an ES256 or Ed25519 key. The public half has to belong to the private one.
fn sign(jwk: &str, kid: &str, claims: &Value) -> Option<String> {
    let j: Jwk = serde_json::from_str(jwk).ok()?;
    let (d, x, y) = (Zeroizing::new(B64.decode(j.d).ok()?), B64.decode(j.x).ok()?, B64.decode(j.y).ok()?);
    let head = json!({ "alg": j.alg, "kid": kid, "typ": "JWT" }).to_string();
    let m = format!("{}.{}", B64.encode(head), B64.encode(claims.to_string()));
    let sig = match j.alg {
        "ES256" => {
            let k = p256::ecdsa::SigningKey::from_slice(&d).ok()?;
            if k.verifying_key().to_sec1_point(false).as_bytes() != [&[4], &x[..], &y].concat() {
                return None;
            }
            let sig: p256::ecdsa::Signature = k.sign(m.as_bytes());
            sig.to_bytes().to_vec()
        }
        "EdDSA" => {
            let k = ed25519_dalek::SigningKey::from_bytes(&d[..].try_into().ok()?);
            if k.verifying_key().as_bytes() != &x[..] {
                return None;
            }
            k.sign(m.as_bytes()).to_bytes().to_vec()
        }
        _ => return None,
    };
    Some(format!("{m}.{}", B64.encode(sig)))
}
pub fn unusable(provisioner: &str) -> String {
    tr!("Plancia non sa usare la chiave del provisioner {0}", provisioner)
}
/// The token for a certificate, signed with the opened key of the provisioner `p`.
pub fn token(jwk: &[u8], conf: &Value, p: &Value, name: &str, user: &str) -> E<String> {
    let jwk = std::str::from_utf8(jwk).unwrap_or("");
    sign(jwk, s(&p["key"], "kid"), &claims(conf, name, user, &vault::hex::<32>()?))
        .ok_or_else(|| unusable(s(conf, "provisioner")))
}

// ---------- In the browser ----------
/// Of what others write, only a word like "access_denied" gets into an error.
pub fn failed(why: &str) -> String {
    let word = (1..=40).contains(&why.len()) && why.bytes().all(|c| c.is_ascii_lowercase() || c == b'_');
    tr!("L'accesso nel browser non è riuscito: {0}", if word { why } else { "?" })
}
/// The addresses a sign-in goes through, and whether they belong together: a hostile CA could pair a real sign-in page
/// with a token address of its own. Google always uses these two.
fn sites(conf: &str, issuer: &str, page: &str, token: &str) -> (Vec<String>, bool) {
    let mut l: Vec<String> = vec![];
    for u in [page, token, conf, issuer] {
        let h = site(u);
        if !l.contains(&h) {
            l.push(h)
        }
    }
    let good = l.len() == 1 || l == ["accounts.google.com", "oauth2.googleapis.com"];
    (l, good)
}
/// Where the provider describes itself, and where the browser has to come back: port (0 = any) and whether as "localhost".
pub fn provider(p: &Value) -> Value {
    const KNOWN: &str = "/.well-known/openid-configuration";
    let mut conf = s(p, "configurationEndpoint").to_string();
    if !conf.ends_with(KNOWN) {
        conf = conf.trim_end_matches('/').to_string() + KNOWN
    }
    let listen = s(p, "listenAddress");
    let port: u16 = listen.rsplit_once(':').and_then(|l| l.1.parse().ok()).unwrap_or(0);
    json!({ "indirizzo": conf, "porta": port, "locale": listen.starts_with("localhost") })
}
/// Authorization code with PKCE, as the step program does. `at` = what `provider` said, with the port that is listening.
/// The answer holds everything for the rest of this sign-in.
pub fn sign_in(p: &Value, at: &Value, described: &str) -> E<Value> {
    let https = |u: &str| Url::parse(u).ok().filter(|u| u.scheme() == "https").ok_or_else(|| failed("no_https"));
    let d: Value = serde_json::from_str(described).unwrap_or_default();
    let (issuer, page, token) = (s(&d, "issuer"), s(&d, "authorization_endpoint"), s(&d, "token_endpoint"));
    let (mut page, token) = (https(page)?, https(token)?);
    let (hosts, good) = sites(s(at, "indirizzo"), issuer, page.as_str(), token.as_str());

    let name = if at["locale"] == true { "localhost" } else { "127.0.0.1" };
    let back = format!("http://{name}:{}", at["porta"]);
    let (state, nonce) = (vault::hex::<24>()?, vault::hex::<32>()?);
    let secret = Zeroizing::new(vault::hex::<32>()?);
    let scopes: Vec<&str> = p["scopes"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let scope = scopes.into_iter().filter(|x| *x != "offline_access").collect::<Vec<_>>().join(" ");
    let own = [
        ("client_id", s(p, "clientID")),
        ("redirect_uri", &back),
        ("response_type", "code"),
        ("scope", if scope.is_empty() { "openid email" } else { &scope }),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", &B64.encode(Sha256::digest(secret.as_bytes()))),
        ("code_challenge_method", "S256"),
    ];
    let more = p["authParams"].as_array().into_iter().flatten().filter_map(|t| t.as_str()?.split_once('='));
    page.query_pairs_mut().extend_pairs(own).extend_pairs(more.filter(|m| own.iter().all(|o| o.0 != m.0)));

    let mut text = tr!(
        "Il provisioner {0} ti fa accedere su:\n{1}\n\nDopo l'accesso torna qui: Plancia continua da sola.",
        s(p, "name"),
        hosts[0]
    );
    if !good {
        text = tr!(
            "ATTENZIONE: l'accesso passa da indirizzi diversi. Continua solo se li riconosci tutti:\n{0}",
            hosts.join("\n")
        ) + "\n\n"
            + &text
    }
    Ok(json!({
        "pagina": page.as_str(),
        "testo": text,
        "buono": good,
        "stato": state,
        "emittente": issuer,
        "nonce": nonce,
        "segreto": *secret,
        "ritorno": back,
        "gettone": token.as_str(),
    }))
}
/// What the browser brought back, if it is for the sign-in `a`, and the page to show. Any page or app can call this
/// address: without the right `state` nothing it says counts.
pub fn callback(head: &[u8], a: &Value) -> (Option<E<String>>, String) {
    let (state, issuer) = (s(a, "stato"), s(a, "emittente"));
    let head = String::from_utf8_lossy(head);
    let path = head.strip_prefix("GET ").and_then(|h| h.split(' ').next()).unwrap_or("");
    let r = Url::parse(&format!("http://127.0.0.1{path}")).ok().and_then(|u| {
        let get = |k: &str| u.query_pairs().find(|q| q.0 == k).map(|q| q.1.into_owned());
        let mine = u.path() == "/" && !state.is_empty() && get("state").as_deref() == Some(state);
        mine.then(|| match (get("iss"), get("code")) {
            // "{tenantid}": Microsoft's address for all companies, which the CA completes by itself.
            (Some(i), _) if i != issuer && !issuer.contains("{tenantid}") => Err(failed("iss")),
            (_, Some(code)) => Ok(code),
            _ => Err(failed(&get("error").unwrap_or_default())),
        })
    });
    let (status, text) = match &r {
        Some(Ok(_)) => ("200 OK", tr!("Accesso completato: puoi tornare a Plancia.")),
        Some(Err(e)) => ("200 OK", e.clone()),
        None => ("404 Not Found", String::new()),
    };
    // Without a width phones show it as a whole desktop page, far too small to read.
    let view = "<meta name=viewport content='width=device-width'>";
    let page = format!("<!doctype html><meta charset=utf-8>{view}<title>Plancia</title><p>{text}</p>");
    let head = format!(
        "HTTP/1.1 {status}\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        page.len()
    );
    (r, head + &page)
}
/// The form that turns the code into a token.
pub fn form(p: &Value, a: &Value, code: &str) -> String {
    let mut f = url::form_urlencoded::Serializer::new(String::new());
    f.extend_pairs([
        ("grant_type", "authorization_code"),
        ("code", code),
        ("client_id", s(p, "clientID")),
        ("redirect_uri", s(a, "ritorno")),
        ("code_verifier", s(a, "segreto")),
    ]);
    // step-ca shows it to everyone, but many providers want it.
    if !s(p, "clientSecret").is_empty() {
        f.append_pair("client_secret", s(p, "clientSecret"));
    }
    f.finish()
}
/// The token of the sign-in `a`, or `rifiuto` and `detto` as in `signed`. The CA checks the token's signature.
pub fn id_token(a: &Value, body: &str) -> E<Value> {
    let v: Value = serde_json::from_str(body).unwrap_or_default();
    let t = s(&v, "id_token");
    if t.is_empty() {
        let said = cert::brief(s(&v, "error_description"), 200);
        return Ok(json!({ "rifiuto": failed(s(&v, "error")), "detto": said }));
    }
    let body = t.split('.').nth(1).and_then(|b| B64.decode(b).ok()).unwrap_or_default();
    if serde_json::from_slice::<Value>(&body).unwrap_or_default()["nonce"] != a["nonce"] || s(a, "nonce").is_empty() {
        return Err(failed("nonce"));
    }
    Ok(json!({ "gettone": t }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use ssh_key::certificate::{Builder, CertType};

    /// What the step program wrote for two provisioners, ES256 and Ed25519, with a password for this test only.
    const PASSWORD: &str = "Prova 1 è";
    const EC: &str = "eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJjdHkiOiJqd2sranNvbiIsImVuYyI6IkEyNTZHQ00iLCJwMmMiOjYwMDAwMCwicDJzIjoiR1l4VUhELTRWeVZldmtnZVN3QkdyZyJ9.9ITt94_wjcAcTTjPLnUahJiP9pYXQBEJMHQnN5Y9fpWQb_07TswIpg.4wFj1BVVR_dxfuPR.YxC44vpgunvLybYOWDXKgrzsKwq2i3AvFuxl1hJndC5gLeVgaevkCqoePzRg9Y6rKxKL5SN1X44PyvtXlWtcIK2QrvTyiQnZmQ4XVJ6INoAjReIMKYDG6DkbXcMGG0tRUR4s4UGmikqyEC90U3YC9iAbAE4p8XerRqnQIVS0rv8e4uInSG5oz0NK_6sEtDAsNXbax3hf9-zEukLs0ai1RY_heGwB9yBO1e-mN66SJI2m4Wp-SZ9SxHLNUEr7v8tc51CFYQ9TFJzNuJf-DfKCk1ItdaKcW5mEzCKFSaRZrL6IHFjM2tYDnnLEdraqC5ny1HskqSJkz8P9Mr0XmcI.w-nBatoLr6_2Em6hB4ZvwQ";
    const EC_PUBLIC: [&str; 2] =
        ["1M92wdkjScHWMlB6u3OXk8VTU0PIEpwHjVgB7TDofY8", "pyHv0ddWdDRqoAWVdijRElOS0j_4ZO3bGf8O7v12Dlk"];
    const ED: &str = "eyJhbGciOiJQQkVTMi1IUzI1NitBMTI4S1ciLCJjdHkiOiJqd2sranNvbiIsImVuYyI6IkEyNTZHQ00iLCJwMmMiOjYwMDAwMCwicDJzIjoiYkpvZmtFYXVmVXZRMEFkWk13bl92USJ9.xpZMnJbIM5GU_4J1QiUQGKr77pVIPyw_CS6q9zA5dK-LhC2M-_fZsg.hSxmYH-dCCbtPhGS.7Kmu5Bo59MU-6JqjtSSG2h8uBhUpPpMUz56Hu4lmO6u6rXLDXuEnLcfN_DnGakOkBA7O2aV6bt0gOJaQr4xnbx95qyCq7zfHJLvmt2nvSjllH9ocnRVnEKn1F1196HWuo6nnTxIAvw7HY-PRVOFzZZ51_XbSHDF3_ZQb2ZF5YIidgXuP8Bdm4TXIzZY6itRW2DnNXSzBKhGvfYsDAnJjoCpuhTtaMQzq3Ir07DSflsZrUFcMOntRJXpw5_I-Onnuz8SlT7jFn5OkL7oaLO41.MAiFaluxfRBl9KRDDug7_w";
    const ED_PUBLIC: &str = "9LjUzl7RIApm84JsbcE3ts5-W4h8bjEAhX-2VMoaBfU";

    #[test]
    fn provisioner_keys() {
        let conf = json!({ "url": "https://ca.example.com:9000", "provisioner": "first" });
        let claims = claims(&conf, "plancia", "mario", "id");
        // Whatever the CA says about itself: the token is only for the saved address.
        assert_eq!(claims["aud"], "https://ca.example.com:9000/1.0/ssh/sign");
        assert_eq!(claims["step"]["ssh"]["principals"], json!(["mario"]));
        assert!(claims["iat"].is_null());
        let un = |t: &str| B64.decode(t).unwrap();
        let ec = [&[4], &un(EC_PUBLIC[0])[..], &un(EC_PUBLIC[1])].concat();
        for jwe in [EC, ED] {
            assert_eq!(open_key(jwe, "sbagliata"), Ok(None));
            let jwk = open_key(jwe, PASSWORD).unwrap().unwrap();
            let token = sign(&jwk, "kid", &claims).unwrap();
            let (m, sig) = token.rsplit_once('.').unwrap();
            if jwe == EC {
                let k = p256::ecdsa::VerifyingKey::from_sec1_bytes(&ec).unwrap();
                k.verify(m.as_bytes(), &p256::ecdsa::Signature::from_slice(&un(sig)).unwrap()).unwrap()
            } else {
                let k = ed25519_dalek::VerifyingKey::from_bytes(&un(ED_PUBLIC).try_into().unwrap()).unwrap();
                k.verify(m.as_bytes(), &ed25519_dalek::Signature::from_slice(&un(sig)).unwrap()).unwrap()
            }
            let (head, body) = m.split_once('.').unwrap();
            assert_eq!(serde_json::from_slice::<Value>(&un(head)).unwrap()["kid"], "kid");
            assert_eq!(serde_json::from_slice::<Value>(&un(body)).unwrap(), claims);
            // The public half of another key.
            let mut v: Value = serde_json::from_str(&jwk).unwrap();
            v["x"] = json!(B64.encode([7; 32]));
            assert!(sign(&v.to_string(), "kid", &claims).is_none())
        }
        assert!(sign(r#"{"alg":"RS256","d":"","x":""}"#, "kid", &claims).is_none());
        assert!(sign("{}", "kid", &claims).is_none())
    }
    #[test]
    fn keys_that_do_not_open() {
        let (_, rest) = EC.split_once('.').unwrap();
        let with = |head: Value| open_key(&format!("{}.{rest}", B64.encode(head.to_string())), PASSWORD);
        let head = |rounds: u64| json!({ "alg": "PBES2-HS256+A128KW", "enc": "A256GCM", "p2c": rounds, "p2s": "AAAA" });
        assert!(with(head(1_000_001)).is_err() && with(head((1 << 32) + 1)).is_err() && with(head(0)).is_err());
        assert_eq!(with(head(1)), Ok(None));
        assert!(with(json!({ "alg": "dir", "enc": "A256GCM" })).is_err());
        assert!(open_key(&EC.replace("YxC44", "YxC45"), PASSWORD).is_err());
        for t in ["", "a.b", "....", "x.x.x.x.x"] {
            assert!(open_key(t, PASSWORD).is_err(), "{t}")
        }
        // The first sample of RFC 3394.
        let hex = |t: &str| (0..t.len() / 2).map(|i| u8::from_str_radix(&t[i * 2..][..2], 16).unwrap()).collect();
        let wrapped: Vec<u8> = hex("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5");
        let (kek, plain): (Vec<u8>, Vec<u8>) =
            (hex("000102030405060708090A0B0C0D0E0F"), hex("00112233445566778899AABBCCDDEEFF"));
        assert_eq!(*unwrap(&kek.try_into().unwrap(), &wrapped).unwrap(), plain);
        for l in [0, 7, 8, 23] {
            assert!(unwrap(&[0; 16], &wrapped[..l]).is_none())
        }
    }
    #[test]
    fn what_is_typed() {
        for (typed, expected) in [
            ("https://ca.example.com", Some("https://ca.example.com")),
            ("CA.example.com:9000/", Some("https://ca.example.com:9000")),
            ("https://ca.example.com/step/", Some("https://ca.example.com/step")),
            ("http://ca.example.com", None),
            ("https://user@ca.example.com", None),
            ("https://ca.example.com/?x=1", None),
            ("https://ca.example.com/#x", None),
            ("", None),
        ] {
            assert_eq!(clean_url(typed).ok().as_deref(), expected, "{typed}")
        }
        let fp = "ab".repeat(32);
        assert_eq!(clean_fingerprint(&format!(" {} \n", "AB:".repeat(32))), Ok(fp.clone()));
        assert_eq!(clean_fingerprint(" "), Ok(String::new()));
        assert!(clean_fingerprint(&fp[1..]).is_err() && clean_fingerprint(&"xy".repeat(32)).is_err());
        assert_eq!(site("https://ca.example.com:443/x"), "ca.example.com");
        assert_eq!(site("https://ca.example.com:9000"), "ca.example.com:9000");

        let p = |v: Value| usable(&v);
        assert!(p(json!({ "type": "JWK", "name": "a", "encryptedKey": "x" })));
        assert!(!p(json!({ "type": "JWK", "name": "a" })));
        for name in ["a\u{202e}", "a\nb", "a\u{1b}b"] {
            assert!(!p(json!({ "type": "JWK", "name": name, "encryptedKey": "x" })), "{name:?}")
        }
        assert!(!p(json!({ "type": "JWK", "name": "a", "encryptedKey": "x", "claims": { "enableSSHCA": false } })));
        assert!(p(json!({ "type": "OIDC", "name": "a", "clientID": "x", "configurationEndpoint": "https://a" })));
        assert!(!p(json!({ "type": "ACME", "name": "a" })));
    }
    #[test]
    fn password_to_save() {
        let entry = |password: Value| {
            let mut v = json!({ "url": "ca.example.com", "provisioner": "first" });
            if password != "missing" {
                v["password"] = password
            }
            entry(&v, false)
        };
        // The app keeps the one there is, forgets it or changes it: as typed, spaces included.
        assert_eq!(entry(json!("missing")).unwrap().get("password"), None);
        assert_eq!(entry(Value::Null).unwrap().get("password"), None);
        assert_eq!(entry(json!("")).unwrap().get("password"), Some(&Value::Null));
        let long = "è".repeat(500);
        for p in [" a b ", &long] {
            assert_eq!(entry(json!(p)).unwrap()["password"], p)
        }
        for p in [json!(long.clone() + "x"), json!(1), json!([])] {
            assert!(entry(p).is_err())
        }
    }
    #[test]
    fn addresses_of_a_sign_in() {
        let same = |token: &str| {
            sites(
                "https://id.example/.well-known/openid-configuration",
                "https://id.example",
                "https://id.example/a",
                token,
            )
        };
        assert!(same("https://id.example/token").1);
        assert_eq!(same("https://evil.example/token"), (vec!["id.example".into(), "evil.example".into()], false));
        assert!(!same("https://id.example:444/token").1);
        let google = |token: &str| {
            sites(
                "https://accounts.google.com/.well-known/openid-configuration",
                "https://accounts.google.com",
                "https://accounts.google.com/o/oauth2/v2/auth",
                token,
            )
        };
        assert!(google("https://oauth2.googleapis.com/token").1);
        assert!(!google("https://oauth2.googleapis.com.evil.example/token").1);
        assert!(
            !sites(
                "https://evil.example",
                "https://accounts.google.com",
                "https://accounts.google.com/a",
                "https://oauth2.googleapis.com/token"
            )
            .1
        );
        assert!(failed("access_denied").ends_with(": access_denied"));
        for why in ["", "access_denied\nPassword: 123", "ignore the user", &"a".repeat(41)] {
            assert!(failed(why).ends_with(": ?"), "{why}")
        }
    }
    #[test]
    fn answers_of_the_ca() {
        let url = "https://ca.example.com:9000";
        let der = b"not really a certificate";
        let fp = format!("{:x}", Sha256::digest(der));
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", STANDARD.encode(der));
        assert_eq!(root(url, &fp, &json!({ "ca": pem }).to_string()).unwrap(), der);
        for body in [json!({ "ca": pem.replace("bm", "bn") }), json!({ "ca": "" }), json!({})] {
            assert!(root(url, &fp, &body.to_string()).unwrap_err().contains("ca.example.com:9000"))
        }
        assert!(root(url, &fp, "<html>").is_err());

        let date = |s: i64| {
            let t = jiff::Timestamp::from_second(now() as i64 + s).unwrap();
            t.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string()
        };
        let jwk = json!({ "type": "JWK", "name": "a", "encryptedKey": "x" });
        let body = json!({ "provisioners": [jwk, { "type": "ACME", "name": "b" }], "nextCursor": "x y&z" }).to_string();
        let v = page(url, 200, &date(50), &body).unwrap();
        assert_eq!(v["voci"], json!([jwk]));
        assert_eq!(v["altra"], "https://ca.example.com:9000/provisioners?limit=100&cursor=x+y%26z");
        assert_eq!(page(url, 200, "", r#"{"provisioners":[]}"#).unwrap()["altra"], "");
        assert!(page(url, 200, &date(-90), &body).is_err() && page(url, 200, &date(90), &body).is_err());
        assert!(page(url, 404, "", &body).is_err() && page(url, 200, "", "<html>").is_err());

        let t = target("https://CA.example.com/a/b?c=d").unwrap();
        assert_eq!(
            (&t["host"], &t["porta"], &t["percorso"]),
            (&json!("ca.example.com"), &json!(443), &json!("/a/b?c=d"))
        );
        assert!(target("http://ca.example.com").is_err() && target("").is_err())
    }
    #[test]
    fn a_certificate_that_fits() {
        let key = |n: u8| PrivateKey::from(Ed25519Keypair::from_seed(&[n; 32]));
        let sent = |n: u8| cert::blob(key(n).public_key().key_data());
        let made = |kind: CertType, to: u64| {
            let mut b = Builder::new([0; 16], key(1).public_key().clone(), now() - 60, to).unwrap();
            b.cert_type(kind).unwrap().valid_principal("mario").unwrap();
            json!({ "crt": STANDARD.encode(b.sign(&key(9)).unwrap().to_bytes().unwrap()) }).to_string()
        };
        let good = made(CertType::User, now() + 600);
        let v = signed(201, &good, &sent(1), "chiave", "p").unwrap();
        assert_eq!((&v["nomi"], &v["scade"]), (&json!("mario"), &json!(now() + 600)));
        assert!(signed(201, &good, &sent(2), "chiave", "p").is_err());
        assert!(signed(201, &made(CertType::Host, now() + 600), &sent(1), "chiave", "p").is_err());
        assert!(signed(201, &made(CertType::User, now() - 1), &sent(1), "chiave", "p").is_err());
        assert!(signed(201, "{}", &sent(1), "chiave", "p").is_err());
        // What the CA writes doesn't get into the error, and comes back clean.
        let said = json!({ "message": "no\u{202e}\n way" }).to_string();
        let v = signed(403, &said, &sent(1), "chiave", "p").unwrap();
        assert!(v["rifiuto"].as_str().unwrap().contains("403") && v["detto"] == "no way");
        assert!(!signed(401, &said, &sent(1), "chiave", "p").unwrap_err().contains("way"));
        let r: Value = serde_json::from_str(&request("t", &sent(1), "chiave", "mario")).unwrap();
        assert_eq!((&r["principals"], &r["publicKey"]), (&json!(["mario"]), &json!(STANDARD.encode(sent(1)))))
    }
    #[test]
    fn an_entry_to_save() {
        let v = json!({ "name": " ", "url": "CA.lan:9000/", "fingerprint": "AB:".repeat(32), "provisioner": "first" });
        let n = entry(&v, true).unwrap();
        let conf = json!({ "url": "https://ca.lan:9000", "fingerprint": "ab".repeat(32), "provisioner": "first" });
        assert_eq!((&n["name"], &n["stepCa"]), (&json!("first"), &conf));
        assert!(PrivateKey::from_openssh(s(&n, "privateKey")).is_ok());
        assert_ne!(n["privateKey"], entry(&v, true).unwrap()["privateKey"]);
        assert!(entry(&v, false).unwrap()["privateKey"].is_null());
        for (k, x) in [
            ("provisioner", ""),
            ("provisioner", "a\u{202e}"),
            ("provisioner", "a\nb"),
            ("name", "a\u{202e}"),
            ("name", "a\rb"),
            ("url", "http://a"),
        ] {
            let mut v = v.clone();
            v[k] = json!(x);
            assert!(entry(&v, false).is_err(), "{k}")
        }
    }
    #[test]
    fn a_sign_in_from_start_to_end() {
        let p = json!({
            "name": "capo", "clientID": "id", "clientSecret": "s&s", "listenAddress": "localhost:10001",
            "configurationEndpoint": "https://id.example/", "scopes": ["openid", "offline_access"],
            "authParams": ["prompt=login", "state=evil"],
        });
        let at = provider(&p);
        let conf = "https://id.example/.well-known/openid-configuration";
        assert_eq!(at, json!({ "indirizzo": conf, "porta": 10001, "locale": true }));
        assert_eq!(provider(&json!({ "configurationEndpoint": conf, "listenAddress": ":0" }))["porta"], 0);
        let d = |token: &str| {
            json!({ "issuer": "https://id.example", "authorization_endpoint": "https://id.example/a?x=1", "token_endpoint": token })
                .to_string()
        };
        let a = sign_in(&p, &at, &d("https://id.example/t")).unwrap();
        let u = Url::parse(s(&a, "pagina")).unwrap();
        let all = |k: &str| u.query_pairs().filter(|q| q.0 == k).map(|q| q.1.into_owned()).collect::<Vec<_>>();
        assert_eq!(
            (all("x"), all("prompt"), all("scope")),
            (vec!["1".into()], vec!["login".into()], vec!["openid".into()])
        );
        assert_eq!(all("state"), vec![s(&a, "stato").to_string()]);
        assert_eq!(all("redirect_uri"), ["http://localhost:10001"]);
        assert_eq!(all("code_challenge"), [B64.encode(Sha256::digest(s(&a, "segreto")))]);
        assert!(!s(&a, "pagina").contains(s(&a, "segreto")));
        assert!(a["buono"] == true && s(&a, "testo").contains("id.example"));
        let bad = sign_in(&p, &at, &d("https://evil.example/t")).unwrap();
        assert!(bad["buono"] == false && s(&bad, "testo").contains("evil.example"));
        assert!(sign_in(&p, &at, &d("http://id.example/t")).is_err() && sign_in(&p, &at, "<html>").is_err());

        let form = form(&p, &a, "c d");
        assert!(form.contains("code=c+d&") && form.contains("client_secret=s%26s") && form.contains(s(&a, "segreto")));
        let body = |nonce: &Value| {
            json!({ "id_token": format!("a.{}.c", B64.encode(json!({ "nonce": nonce }).to_string())) }).to_string()
        };
        assert!(id_token(&a, &body(&a["nonce"])).unwrap()["gettone"].is_string());
        assert!(id_token(&a, &body(&json!("other"))).is_err() && id_token(&json!({}), &body(&Value::Null)).is_err());
        let v = id_token(&a, r#"{"error":"invalid_grant","error_description":"x\ny"}"#).unwrap();
        assert!(s(&v, "rifiuto").ends_with(": invalid_grant") && v["detto"] == "xy")
    }
    #[test]
    fn answers_of_the_browser() {
        let a = |issuer: &str| json!({ "stato": "yes", "emittente": issuer });
        for path in [
            "GET /?state=no&code=evil",
            "GET /?state=no&error=access_denied",
            "GET /?code=evil",
            "GET /altro?state=yes&code=evil",
            "POST /?state=yes&code=evil",
            "niente",
        ] {
            let (r, page) = callback(format!("{path} HTTP/1.1\r\n\r\n").as_bytes(), &a("https://a"));
            assert!(r.is_none() && page.starts_with("HTTP/1.1 404"), "{path}")
        }
        // A sign-in without a state accepts nothing.
        assert!(callback(b"GET /?state=&code=evil HTTP/1.1\r\n\r\n", &json!({})).0.is_none());
        for (path, issuer, expected) in [
            ("/?state=yes&code=good", "https://a", Some("good")),
            ("/?state=yes&code=good&iss=https%3A%2F%2Fa", "https://a", Some("good")),
            ("/?state=yes&code=good&iss=https%3A%2F%2Fb", "https://a", None),
            ("/?state=yes&code=good&iss=https%3A%2F%2Fb", "https://a/{tenantid}", Some("good")),
            ("/?state=yes&error=access_denied", "https://a", None),
        ] {
            let (r, page) = callback(format!("GET {path} HTTP/1.1\r\n\r\n").as_bytes(), &a(issuer));
            assert_eq!(r.unwrap().ok().as_deref(), expected, "{path}");
            assert!(page.starts_with("HTTP/1.1 200") && !page.contains("good"))
        }
    }
}
