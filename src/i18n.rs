//! The same dictionary as the interface (src/shared/texts.ts): the Italian text is the key.
use std::{
    collections::HashMap,
    sync::{LazyLock, RwLock},
};

static TEXTS: LazyLock<HashMap<String, [String; 2]>> =
    LazyLock::new(|| serde_json::from_str(include_str!("../data/i18n.json")).expect("dizionario"));
static LANG: RwLock<&'static str> = RwLock::new("it");

pub fn set(code: &str) {
    *LANG.write().unwrap() = match code.get(..2).unwrap_or("").to_lowercase().as_str() {
        "it" => "it",
        "de" => "de",
        _ => "en",
    }
}
pub fn get() -> &'static str {
    *LANG.read().unwrap()
}
/// The whole dictionary in the chosen language; empty in Italian, because there the key already is the text.
pub fn all() -> HashMap<&'static str, &'static str> {
    match get() {
        "it" => HashMap::new(),
        l => TEXTS.iter().map(|(k, x)| (k.as_str(), x[(l == "de") as usize].as_str())).collect(),
    }
}
pub fn tr(key: &str, v: &[&dyn std::fmt::Display]) -> String {
    let t = match get() {
        "it" => key,
        l => TEXTS.get(key).map_or(key, |x| x[(l == "de") as usize].as_str()),
    };
    let mut out = String::with_capacity(t.len());
    let mut rest = t;
    // Values aren't read again: a name that contains "{0}" stays as it is.
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let b = rest[i..].as_bytes();
        if b.len() > 2
            && b[1].is_ascii_digit()
            && b[2] == b'}'
            && let Some(x) = v.get((b[1] - b'0') as usize)
        {
            out.push_str(&x.to_string());
            rest = &rest[i + 3..]
        } else {
            out.push('{');
            rest = &rest[i + 1..]
        }
    }
    out + rest
}
#[macro_export]
macro_rules! tr { ($k:literal $(, $v:expr)* $(,)?) => {{ let t = $crate::i18n::tr($k, &[$(&$v),*]); t }} }
