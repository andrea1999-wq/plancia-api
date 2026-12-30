//! Il motore dentro l'app Android. Kotlin vede una sola classe, `it.plancia.app.Motore`: domande in JSON e un terminale.
//! Qui non c'è rete: collegamenti, file e finestre li fa l'app.
pub mod desktop;
pub mod questions;
pub mod screen;

use jni::{EnvUnowned, errors::{Error, ThrowRuntimeExAndDefault}, objects::{JByteArray, JClass, JIntArray}, sys::{jint, jlong}};
use screen::Schermo;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Domanda e risposta in JSON, UTF-8. Gli errori previsti tornano come {"errore": …}: un'eccezione vuol dire che c'è un difetto.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_chiedi<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, q: JByteArray<'l>) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let q = Zeroizing::new(env.convert_byte_array(&q)?); env.byte_array_from_slice(&questions::rispondi(&q, &[])) }).resolve::<ThrowRuntimeExAndDefault>()
}
/// Come `chiedi`, con la chiave dell'archivio a parte: chi chiama la cancella appena ha la risposta.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_chiediCon<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, q: JByteArray<'l>, chiave: JByteArray<'l>) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let (q, k) = (Zeroizing::new(env.convert_byte_array(&q)?), Zeroizing::new(env.convert_byte_array(&chiave)?)); env.byte_array_from_slice(&questions::rispondi(&q, &k)) }).resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_ricava<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, password: JByteArray<'l>, kdf: JByteArray<'l>) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let p = Zeroizing::new(env.convert_byte_array(&password)?); let k = env.convert_byte_array(&kdf)?; env.byte_array_from_slice(&questions::deriva(&p, &k)) }).resolve::<ThrowRuntimeExAndDefault>()
}

type Presa = Mutex<Schermo>;
/// # Safety
/// `h` viene da `nuovo` e non è ancora passato da `chiudi`: lo garantisce la classe Kotlin `Schermo`, che lo azzera sotto lo stesso blocco.
unsafe fn presa<'a>(h: jlong) -> &'a Presa { unsafe { &*(h as *const Presa) } }
fn misura(n: jint) -> u16 { n.clamp(2, 1000) as u16 }

#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_nuovo<'l>(_: EnvUnowned<'l>, _: JClass<'l>, colonne: jint, righe: jint) -> jlong { Box::into_raw(Box::new(Mutex::new(Schermo::new(misura(colonne), misura(righe))))) as jlong }
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_chiudi<'l>(_: EnvUnowned<'l>, _: JClass<'l>, h: jlong) { if h != 0 { drop(unsafe { Box::from_raw(h as *mut Presa) }) } }
/// Dà al terminale quello che arriva dal server; restituisce quello che il terminale deve rispondere, di solito niente.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_scrivi<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong, dati: JByteArray<'l>) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let d = env.convert_byte_array(&dati)?; let r = unsafe { presa(h) }.lock().unwrap().scrivi(&d); env.byte_array_from_slice(&r) }).resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_misura<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong, colonne: jint, righe: jint) {
    env.with_env(|_| -> Result<_, Error> { unsafe { presa(h) }.lock().unwrap().misura(misura(colonne), misura(righe)); Ok(()) }).resolve::<ThrowRuntimeExAndDefault>()
}
/// Le righe da disegnare, `indietro` righe sopra il fondo. Il formato è descritto in `Schermo::disegna`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_disegna<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong, indietro: jint) -> JIntArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let v = unsafe { presa(h) }.lock().unwrap().disegna(indietro.max(0) as usize); let a = env.new_int_array(v.len())?; a.set_region(env, 0, &v)?; Ok(a) }).resolve::<ThrowRuntimeExAndDefault>()
}
/// Testo fra due punti (riga 0 = prima riga dello schermo, negative = quelle già passate), UTF-8.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_testo<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong, y0: jint, x0: jint, y1: jint, x1: jint) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let t = unsafe { presa(h) }.lock().unwrap().testo((y0, x0), (y1, x1)); env.byte_array_from_slice(t.as_bytes()) }).resolve::<ThrowRuntimeExAndDefault>()
}

// ---------- desktop remoto ----------
type Banco = Mutex<(desktop::Desktop, Vec<u8>)>;
/// # Safety
/// Come `presa`: il numero viene da `desktopNuovo` e la classe Kotlin `Desktop` lo usa solo finché non lo ha chiuso.
unsafe fn banco<'a>(h: jlong) -> &'a Banco { unsafe { &*(h as *const Banco) } }
/// Primo byte: 0 si sta collegando, 1 aperto (seguono i byte da mandare), 2 finito (segue il perché).
fn esito(e: desktop::Esito) -> Vec<u8> { use desktop::Esito::*; let (n, mut b) = match e { Collega(b) => (0, b), Aperta(b) => (1, b), Finita(m) => (2, m.into_bytes()) }; b.insert(0, n); b }

#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopNuovo<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, q: JByteArray<'l>) -> jlong {
    env.with_env(|env| -> Result<_, Error> { let mut q: serde_json::Value = serde_json::from_slice(&env.convert_byte_array(&q)?).unwrap_or_default(); let d = desktop::Desktop::nuovo(&q); plancia_motore::vault::wipe(&mut q); Ok(d.map_or(0, |(d, ciao)| Box::into_raw(Box::new(Mutex::new((d, ciao)))) as jlong)) }).resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopChiudi<'l>(_: EnvUnowned<'l>, _: JClass<'l>, h: jlong) { if h != 0 { drop(unsafe { Box::from_raw(h as *mut Banco) }) } }
/// Il primo saluto, da mandare prima del TLS.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopSaluto<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong) -> JByteArray<'l> { env.with_env(|env| -> Result<_, Error> { env.byte_array_from_slice(&unsafe { banco(h) }.lock().unwrap().1) }).resolve::<ThrowRuntimeExAndDefault>() }
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopSicuro<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong, risposta: JByteArray<'l>, cert: JByteArray<'l>) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let (r, c) = (env.convert_byte_array(&risposta)?, env.convert_byte_array(&cert)?); let e = esito(unsafe { banco(h) }.lock().unwrap().0.sicuro(&r, &c)); env.byte_array_from_slice(&e) }).resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopArrivo<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong, dati: JByteArray<'l>) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let d = env.convert_byte_array(&dati)?; let e = esito(unsafe { banco(h) }.lock().unwrap().0.arrivo(&d)); env.byte_array_from_slice(&e) }).resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopEventi<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong, eventi: JIntArray<'l>) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let mut v = vec![0; eventi.len(env)?]; eventi.get_region(env, 0, &mut v)?; let b = unsafe { banco(h) }.lock().unwrap().0.eventi(&v); env.byte_array_from_slice(&b) }).resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopMisura<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong, larga: jint, alta: jint) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let b = unsafe { banco(h) }.lock().unwrap().0.misura(larga.max(0) as u32, alta.max(0) as u32); env.byte_array_from_slice(&b) }).resolve::<ThrowRuntimeExAndDefault>()
}
/// `si` diverso da zero = lo schermo si vede: il server manda le immagini.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopMostra<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong, si: jint) -> JByteArray<'l> { env.with_env(|env| -> Result<_, Error> { env.byte_array_from_slice(&unsafe { banco(h) }.lock().unwrap().0.mostra(si != 0)) }).resolve::<ThrowRuntimeExAndDefault>() }
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopSaluta<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong) -> JByteArray<'l> { env.with_env(|env| -> Result<_, Error> { env.byte_array_from_slice(&unsafe { banco(h) }.lock().unwrap().0.saluta()) }).resolve::<ThrowRuntimeExAndDefault>() }
/// Il pezzo di schermo cambiato: vedi `Desktop::cambiato`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopCambiato<'l>(mut env: EnvUnowned<'l>, _: JClass<'l>, h: jlong) -> JIntArray<'l> {
    env.with_env(|env| -> Result<_, Error> { let v = unsafe { banco(h) }.lock().unwrap().0.cambiato(); let a = env.new_int_array(v.len())?; a.set_region(env, 0, &v)?; Ok(a) }).resolve::<ThrowRuntimeExAndDefault>()
}
