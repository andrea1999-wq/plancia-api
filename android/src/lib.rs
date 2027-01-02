//! The engine inside the Android app. Kotlin sees a single class, `it.plancia.app.Motore`: questions in JSON and a
//! terminal.
//! There is no network here: connections, files and windows are the app's job.
pub mod desktop;
pub mod questions;
pub mod screen;

use jni::{
    EnvUnowned,
    errors::{Error, ThrowRuntimeExAndDefault},
    objects::{JByteArray, JClass, JIntArray},
    sys::{jint, jlong},
};
use screen::TermScreen;
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Question and answer in JSON, UTF-8. Expected errors come back as {"errore": …}: an exception means there is a bug.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_askFor<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    q: JByteArray<'l>,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let q = Zeroizing::new(env.convert_byte_array(&q)?);
        env.byte_array_from_slice(&questions::answer(&q, &[]))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
/// Like `askFor`, with the vault's key kept apart: the caller erases it as soon as it has the answer.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_askWith<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    q: JByteArray<'l>,
    public_key: JByteArray<'l>,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let (q, k) =
            (Zeroizing::new(env.convert_byte_array(&q)?), Zeroizing::new(env.convert_byte_array(&public_key)?));
        env.byte_array_from_slice(&questions::answer(&q, &k))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_deriveKey<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    password: JByteArray<'l>,
    kdf: JByteArray<'l>,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let p = Zeroizing::new(env.convert_byte_array(&password)?);
        let k = env.convert_byte_array(&kdf)?;
        env.byte_array_from_slice(&questions::derive(&p, &k))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
/// Like `deriveKey`, for the key of a step-ca provisioner.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_openProvisioner<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    password: JByteArray<'l>,
    jwe: JByteArray<'l>,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let p = Zeroizing::new(env.convert_byte_array(&password)?);
        let j = env.convert_byte_array(&jwe)?;
        env.byte_array_from_slice(&questions::open_provisioner(&p, &j))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

type TermHandle = Mutex<TermScreen>;
/// # Safety
/// `h` comes from `create` and hasn't been through `close` yet: the Kotlin class `TermScreen` guarantees it, because it
/// zeroes it under the same lock.
unsafe fn handle<'a>(h: jlong) -> &'a TermHandle {
    unsafe { &*(h as *const TermHandle) }
}
fn resize(n: jint) -> u16 {
    n.clamp(2, 1000) as u16
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_create<'l>(
    _: EnvUnowned<'l>,
    _: JClass<'l>,
    columns: jint,
    rows: jint,
) -> jlong {
    Box::into_raw(Box::new(Mutex::new(TermScreen::new(resize(columns), resize(rows))))) as jlong
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_close<'l>(_: EnvUnowned<'l>, _: JClass<'l>, h: jlong) {
    if h != 0 {
        drop(unsafe { Box::from_raw(h as *mut TermHandle) })
    }
}
/// Gives the terminal what arrives from the server; returns what the terminal must answer, usually nothing.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_write<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
    data: JByteArray<'l>,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let d = env.convert_byte_array(&data)?;
        let r = unsafe { handle(h) }.lock().unwrap().write(&d);
        env.byte_array_from_slice(&r)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_resize<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
    columns: jint,
    rows: jint,
) {
    env.with_env(|_| -> Result<_, Error> {
        unsafe { handle(h) }.lock().unwrap().resize(resize(columns), resize(rows));
        Ok(())
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
/// The lines to draw, `back` lines above the bottom. The format is described in `TermScreen::render`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_render<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
    back: jint,
) -> JIntArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let v = unsafe { handle(h) }.lock().unwrap().render(back.max(0) as usize);
        let a = env.new_int_array(v.len())?;
        a.set_region(env, 0, &v)?;
        Ok(a)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
/// Text between two points (line 0 = first line of the screen, negative = those already gone by), UTF-8.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_screenText<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
    y0: jint,
    x0: jint,
    y1: jint,
    x1: jint,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let t = unsafe { handle(h) }.lock().unwrap().text((y0, x0), (y1, x1));
        env.byte_array_from_slice(t.as_bytes())
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}

// ---------- remote desktop ----------
type DeskHandle = Mutex<(desktop::Desktop, Vec<u8>)>;
/// # Safety
/// Like `handle`: the number comes from `desktopCreate` and the Kotlin class `Desktop` uses it only until it has closed
/// it.
unsafe fn desk<'a>(h: jlong) -> &'a DeskHandle {
    unsafe { &*(h as *const DeskHandle) }
}
/// First byte: 0 connecting, 1 open (followed by the bytes to send), 2 over (followed by the reason).
fn outcome(e: desktop::StepResult) -> Vec<u8> {
    use desktop::StepResult::*;
    let (n, mut b) = match e {
        Connecting(b) => (0, b),
        Open(b) => (1, b),
        Ended(m) => (2, m.into_bytes()),
    };
    b.insert(0, n);
    b
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopCreate<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    q: JByteArray<'l>,
) -> jlong {
    env.with_env(|env| -> Result<_, Error> {
        let mut q: serde_json::Value = serde_json::from_slice(&env.convert_byte_array(&q)?).unwrap_or_default();
        let d = desktop::Desktop::create(&q);
        plancia_motore::vault::wipe(&mut q);
        Ok(d.map_or(0, |(d, ciao)| Box::into_raw(Box::new(Mutex::new((d, ciao)))) as jlong))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopClose<'l>(_: EnvUnowned<'l>, _: JClass<'l>, h: jlong) {
    if h != 0 {
        drop(unsafe { Box::from_raw(h as *mut DeskHandle) })
    }
}
/// The first greeting, to be sent before the TLS.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopGreeting<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> { env.byte_array_from_slice(&unsafe { desk(h) }.lock().unwrap().1) })
        .resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopSecure<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
    reply: JByteArray<'l>,
    cert: JByteArray<'l>,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let (r, c) = (env.convert_byte_array(&reply)?, env.convert_byte_array(&cert)?);
        let e = outcome(unsafe { desk(h) }.lock().unwrap().0.secure(&r, &c));
        env.byte_array_from_slice(&e)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopReceive<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
    data: JByteArray<'l>,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let d = env.convert_byte_array(&data)?;
        let e = outcome(unsafe { desk(h) }.lock().unwrap().0.receive(&d));
        env.byte_array_from_slice(&e)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopEvents<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
    events: JIntArray<'l>,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let mut v = vec![0; events.len(env)?];
        events.get_region(env, 0, &mut v)?;
        let b = unsafe { desk(h) }.lock().unwrap().0.events(&v);
        env.byte_array_from_slice(&b)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopResize<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
    width: jint,
    height: jint,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let b = unsafe { desk(h) }.lock().unwrap().0.resize(width.max(0) as u32, height.max(0) as u32);
        env.byte_array_from_slice(&b)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
/// `on` other than zero = the screen is visible: the server sends the images.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopShow<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
    on: jint,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        env.byte_array_from_slice(&unsafe { desk(h) }.lock().unwrap().0.show(on != 0))
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopGoodbye<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
) -> JByteArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        env.byte_array_from_slice(&unsafe { desk(h) }.lock().unwrap().0.farewell())
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
/// The piece of the screen that changed: see `Desktop::changed`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_it_plancia_app_Motore_desktopChanged<'l>(
    mut env: EnvUnowned<'l>,
    _: JClass<'l>,
    h: jlong,
) -> JIntArray<'l> {
    env.with_env(|env| -> Result<_, Error> {
        let v = unsafe { desk(h) }.lock().unwrap().0.changed();
        let a = env.new_int_array(v.len())?;
        a.set_region(env, 0, &v)?;
        Ok(a)
    })
    .resolve::<ThrowRuntimeExAndDefault>()
}
