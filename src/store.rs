//! A local copy that can always be used + a shared file (on any drive), merged entry by entry.
use crate::{
    drive, tr,
    vault::{self, Fail, Unlocked, alive, at, id},
};
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
    time::UNIX_EPOCH,
};
use zeroize::Zeroizing;

/// `password` is missing after unlocking with Windows Hello: the key is enough for everything except a file with
/// another salt.
struct Open {
    u: Unlocked,
    password: Option<Zeroizing<String>>,
}
#[derive(Default)]
struct Inner {
    doc: Vec<Value>,
    open: Option<Open>,
    sync_file: String,
    seen: String,
    synced: Option<Vec<Value>>,
    sync: Value,
    /** Changes at every unlock, lock or change of file: whoever was halfway through a sync notices. */
    epoch: u64,
}
/// `turn`: one sync at a time. It is always taken before `i`, which instead is held only for a moment.
pub struct Store {
    pub file: PathBuf,
    backups: PathBuf,
    i: Mutex<Inner>,
    turn: Mutex<()>,
}

/// A file only the user can read.
pub fn open_private(f: &Path, append: bool) -> std::io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.create(true);
    if append {
        o.append(true);
    } else {
        o.write(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(f)
}
pub fn write_private(f: &Path, b: &[u8]) -> std::io::Result<()> {
    open_private(f, false)?.write_all(b)
}
pub fn write_atomic(file: &Path, text: &str) -> std::io::Result<()> {
    let tmp =
        file.with_file_name(format!(".{}.{}.tmp", file.file_name().unwrap().to_string_lossy(), std::process::id()));
    let mut f = open_private(&tmp, false)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, file)
}
/// UTC day "YYYY-MM-DD" (civil calendar, Hinnant's algorithm).
pub fn day(ms: i64) -> String {
    let z = ms.div_euclid(86_400_000) + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", yoe + era * 400 + (m <= 2) as i64, m, doy - (153 * mp + 2) / 5 + 1)
}
fn stamp(f: &Path) -> String {
    fs::metadata(f)
        .ok()
        .and_then(|m| Some(format!("{}:{}", m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_nanos(), m.len())))
        .unwrap_or_default()
}
fn check_password(pw: &str) -> Result<(), Fail> {
    if pw.chars().count() < 10 {
        Err(Fail::Other(tr!("Usa almeno 10 caratteri")))
    } else if vault::weak(pw) {
        Err(Fail::Other(tr!("Troppo facile da indovinare: usa una frase o più parole")))
    } else {
        Ok(())
    }
}
fn disk_error(e: std::io::Error) -> Fail {
    Fail::Other(e.to_string())
}

impl Inner {
    fn unlocked(&self) -> Result<&Open, Fail> {
        self.open.as_ref().ok_or_else(|| Fail::Other(tr!("Archivio bloccato")))
    }
    fn save(&self, s: &Store) -> Result<(), Fail> {
        s.write(&self.doc, &self.unlocked()?.u)
    }
}
/// What is needed to read and write the shared file without holding up the vault: the drive may not answer for minutes.
struct Trip {
    epoch: u64,
    file: PathBuf,
    u: Unlocked,
    password: Option<Zeroizing<String>>,
    seen: String,
    quiet: bool,
}
impl Trip {
    fn read(&self, f: &Path) -> Result<Vec<Value>, Fail> {
        let e = vault::parse(&fs::read_to_string(f).map_err(disk_error)?)?;
        // Created by another device with another salt: the password is the same, the key isn't.
        if e.kdf == self.u.kdf {
            return vault::unseal(&e, &self.u);
        }
        let p = self.password.as_ref().ok_or_else(|| {
            Fail::Other(tr!(
                "Il file condiviso viene da un altro dispositivo: blocca Plancia e aprila una volta con la password"
            ))
        })?;
        vault::unseal(&e, &vault::derive(p, &e.kdf)?)
    }
}

impl Store {
    pub fn new(dir: &Path) -> std::io::Result<Self> {
        let backups = dir.join("backup");
        fs::create_dir_all(&backups)?;
        Ok(Self {
            file: dir.join("archivio.plancia"),
            backups,
            turn: Mutex::new(()),
            i: Mutex::new(Inner { sync: json!({ "state": "off" }), ..Default::default() }),
        })
    }
    fn l(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.i.lock().unwrap()
    }
    pub fn status(&self) -> &'static str {
        if self.l().open.is_some() {
            "aperto"
        } else if self.file.exists() {
            "bloccato"
        } else {
            "nuovo"
        }
    }
    pub fn sync_state(&self) -> Value {
        self.l().sync.clone()
    }
    pub fn set_sync_file(&self, f: &str) {
        let mut i = self.l();
        i.sync_file = f.into();
        i.seen.clear();
        i.synced = None;
        i.epoch += 1
    }
    fn write(&self, doc: &Vec<Value>, u: &Unlocked) -> Result<(), Fail> {
        let text = vault::seal(doc, u)?;
        // One copy a day, the last 14: it is always possible to go back.
        let copy = self.backups.join(format!("archivio-{}.plancia", day(vault::now())));
        if self.file.exists() && !copy.exists() {
            fs::copy(&self.file, &copy).map_err(disk_error)?;
            let mut l: Vec<_> = fs::read_dir(&self.backups)
                .map_err(disk_error)?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().is_some_and(|n| {
                        let n = n.to_string_lossy();
                        n.starts_with("archivio-") && n.as_bytes().get(9).is_some_and(u8::is_ascii_digit)
                    })
                })
                .collect();
            l.sort();
            for f in l.iter().rev().skip(14) {
                let _ = fs::remove_file(f);
            }
        }
        write_atomic(&self.file, &text).map_err(disk_error)
    }

    fn open(&self, password: Option<&str>, u: Unlocked, doc: Vec<Value>) {
        let mut i = self.l();
        i.open = Some(Open { u, password: password.map(|p| Zeroizing::new(p.into())) });
        i.doc = doc;
        i.seen.clear();
        i.synced = None;
        i.epoch += 1
    }
    fn fresh(&self) -> Result<(), Fail> {
        if self.status() == "nuovo" { Ok(()) } else { Err(Fail::Other(tr!("Esiste già un archivio su questo PC"))) }
    }
    pub fn create(&self, pw: &str) -> Result<(), Fail> {
        self.fresh()?;
        check_password(pw)?;
        self.open(Some(pw), vault::derive(pw, &vault::new_kdf()?)?, vec![]);
        self.l().save(self)
    }
    /// First start on another PC: it starts from the file already on the drive.
    pub fn adopt(&self, file: &Path, pw: &str) -> Result<(), Fail> {
        self.fresh()?;
        self.load(file, pw)?;
        self.l().save(self)
    }
    pub fn unlock(&self, pw: &str) -> Result<(), Fail> {
        self.load(&self.file, pw)
    }
    fn load(&self, f: &Path, pw: &str) -> Result<(), Fail> {
        let e = vault::parse(&fs::read_to_string(f).map_err(disk_error)?)?;
        let u = vault::derive(pw, &e.kdf)?;
        let d = vault::unseal(&e, &u)?;
        self.open(Some(pw), u, d);
        Ok(())
    }
    /// Unlocking without a password: `key` gives the key for this vault's parameters.
    pub fn unlock_with(&self, key: impl FnOnce(&vault::Kdf) -> Result<Unlocked, Fail>) -> Result<(), Fail> {
        let e = vault::parse(&fs::read_to_string(&self.file).map_err(disk_error)?)?;
        let u = key(&e.kdf)?;
        let d = vault::unseal(&e, &u)?;
        self.open(None, u, d);
        Ok(())
    }
    pub fn key(&self) -> Option<Unlocked> {
        self.l().open.as_ref().map(|o| o.u.clone())
    }
    pub fn lock(&self) {
        let mut i = self.l();
        i.open = None;
        i.epoch += 1;
        i.doc.iter_mut().for_each(vault::wipe);
        i.doc.clear();
        if let Some(mut l) = i.synced.take() {
            l.iter_mut().for_each(vault::wipe)
        }
    }
    /// Changes the password only if what is on the drive has already been read and merged: otherwise another PC's work
    /// would be lost. Returns how many earlier copies stayed as they were.
    pub fn change_password(&self, old: &str, new: &str) -> Result<usize, Fail> {
        let kdf = {
            let i = self.l();
            let o = i.open.as_ref().ok_or(Fail::Password)?;
            if o.password.as_ref().is_some_and(|p| **p != old) {
                return Err(Fail::Password);
            }
            o.password.is_none().then(|| o.u.kdf.clone())
        };
        // Opened with Windows Hello: the previous password is checked by deriving the key again. From here on it is
        // known.
        if let Some(k) = kdf {
            let u = vault::derive(old, &k)?;
            let mut i = self.l();
            let o = i.open.as_mut().filter(|o| o.u.kdf == k && o.u.raw() == u.raw()).ok_or(Fail::Password)?;
            o.password = Some(Zeroizing::new(old.into()))
        }
        check_password(new)?;
        let _turn = self.turn.lock().unwrap();
        let shared = PathBuf::from(&self.l().sync_file);
        let far = !shared.as_os_str().is_empty();
        if far {
            let mut still = false;
            for _ in 0..3 {
                self.sync_round().map_err(|e| {
                    Fail::Other(match e {
                        Fail::Password => tr!("Password non cambiata: il file condiviso ne usa già un'altra. Prima sistema la sincronizzazione nelle Impostazioni"),
                        Fail::Other(m) => tr!("Password non cambiata: prima devo leggere il file condiviso ({0})", m),
                    })
                })?;
                still = self.l().seen == stamp(&shared);
                if still {
                    break;
                }
            }
            if !still {
                return Err(Fail::Other(tr!(
                    "Password non cambiata: il file condiviso sta cambiando, riprova tra poco"
                )));
            }
        }
        let epoch = self.l().epoch;
        let next = Open { u: vault::derive(new, &vault::new_kdf()?)?, password: Some(Zeroizing::new(new.into())) };
        let u = next.u.clone();
        // If Plancia was locked in the meantime it must not be reopened from here.
        let (was, doc) = {
            let mut i = self.l();
            if i.epoch != epoch {
                return Err(Fail::Other(tr!("Archivio bloccato")));
            }
            self.write(&i.doc, &next.u)?;
            i.epoch += 1;
            (i.open.replace(next).unwrap(), i.doc.clone())
        };
        if far && let Err(e) = vault::seal(&doc, &u).and_then(|t| write_atomic(&shared, &t).map_err(disk_error)) {
            // The drive doesn't accept the write: back to the previous password here too.
            let mut i = self.l();
            if i.open.is_some() {
                self.write(&i.doc, &was.u)?;
                i.open = Some(was);
                i.epoch += 1
            } else {
                self.write(&doc, &was.u)?
            }
            return Err(e);
        }
        if far {
            let mut i = self.l();
            i.seen = stamp(&shared);
            i.synced = Some(doc)
        }
        Ok(self.rekey(&was, old, &u))
    }
    /// After a password change the earlier copies move to the new one too: whoever knew the old one must not be able to
    /// open them. Those that don't open aren't touched, but they are counted.
    fn rekey(&self, was: &Open, old: &str, now: &Unlocked) -> usize {
        fs::read_dir(&self.backups)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .chain([self.file.with_file_name("archivio.prima-dell-aggiornamento.plancia")])
            .filter(|p| p.is_file() && p.extension().is_some_and(|x| x == "plancia"))
            .filter(|f| {
                let go = || -> Result<(), Fail> {
                    let e = vault::parse(&fs::read_to_string(f).map_err(disk_error)?)?;
                    if e.kdf == now.kdf {
                        return Ok(());
                    }
                    let d = if e.kdf == was.u.kdf {
                        vault::unseal(&e, &was.u)
                    } else {
                        vault::unseal(&e, &vault::derive(old, &e.kdf)?)
                    }?;
                    write_atomic(f, &vault::seal(&d, now)?).map_err(disk_error)
                };
                go().is_err()
            })
            .count()
    }

    pub fn items(&self, kind: &str) -> Vec<Value> {
        self.l().doc.iter().filter(|i| i["type"] == kind && alive(i)).cloned().collect()
    }
    pub fn get(&self, key: &str) -> Option<Value> {
        self.l().doc.iter().find(|i| id(i) == key && alive(i)).cloned()
    }
    pub fn get_as(&self, key: &str, kind: &str) -> Option<Value> {
        self.get(key).filter(|i| i["type"] == kind)
    }
    pub fn put(&self, items: Vec<Value>) -> Result<(), Fail> {
        let mut i = self.l();
        i.unlocked()?;
        let before = i.doc.clone();
        for mut it in items {
            let old = i.doc.iter().position(|x| id(x) == id(&it)).map(|p| i.doc.remove(p));
            it["updatedAt"] = json!(vault::now().max(old.map_or(0, |o| at(&o) + 1)));
            i.doc.push(it)
        }
        i.save(self).inspect_err(|_| i.doc = before)
    }
    pub fn remove(&self, key: &str) -> Result<(), Fail> {
        let mut i = self.l();
        i.unlocked()?;
        let before = i.doc.clone();
        if let Some(p) = i.doc.iter().position(|x| id(x) == key && alive(x)) {
            let t = vault::tombstone(&i.doc[p]);
            i.doc.remove(p);
            i.doc.push(t);
            return i.save(self).inspect_err(|_| i.doc = before);
        }
        Ok(())
    }
    /// Reads the shared file, merges it and writes it back. The vault is held only for the merge: if the drive stalls,
    /// locking Plancia works all the same. Returns true if the local data changed. To be called while holding `turn`.
    fn sync_round(&self) -> Result<bool, Fail> {
        let t = {
            let i = self.l();
            let o = i.unlocked()?;
            Trip {
                epoch: i.epoch,
                file: PathBuf::from(&i.sync_file),
                u: o.u.clone(),
                password: o.password.clone(),
                seen: i.seen.clone(),
                quiet: i.synced.as_ref() == Some(&i.doc),
            }
        };
        let f = &t.file;
        let dir = f.parent().unwrap_or(Path::new("")).to_path_buf();
        if !dir.is_dir() {
            return Err(Fail::Other(tr!("Cartella di sincronizzazione non trovata")));
        }
        let (name, stem, ext) = (
            f.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            f.file_stem().unwrap_or_default().to_string_lossy().into_owned(),
            format!(".{}", f.extension().unwrap_or_default().to_string_lossy()),
        );
        let now = stamp(f);
        let pc = drive::pc();
        let conflicts: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(disk_error)?
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n != name
                    && n.strip_prefix(&*stem)
                        .and_then(|x| x.strip_suffix(&*ext))
                        .is_some_and(|x| drive::is_conflict(x, &pc))
            })
            .map(|e| e.path())
            .collect();
        if !now.is_empty() && now == t.seen && conflicts.is_empty() && t.quiet {
            return Ok(false);
        }
        let shared = if now.is_empty() { vec![] } else { t.read(f)? };
        // A copy that doesn't open isn't ours: it isn't touched.
        let extra: Vec<(PathBuf, Vec<Value>)> = conflicts
            .into_iter()
            .filter_map(|c| {
                let d = t.read(&c).ok()?;
                Some((c, d))
            })
            .collect();
        // First it is saved here, then used: if the disk is full, what stays in memory is what is really on disk.
        let (changed, mut doc) = {
            let mut i = self.l();
            if i.epoch != t.epoch {
                return Ok(false);
            }
            let mut all = vec![&i.doc, &shared];
            all.extend(extra.iter().map(|x| &x.1));
            let merged = vault::merge(&all);
            let changed = !vault::same(&merged, &i.doc);
            if changed {
                self.write(&merged, &t.u)?
            }
            i.doc = merged;
            (changed, i.doc.clone())
        };
        let r = (|| {
            let mut seen = now.clone();
            if now.is_empty() || !vault::same(&doc, &shared) {
                // Another PC wrote during the merge: it is read again on the next round instead of being covered.
                if stamp(f) != now {
                    return Ok(None);
                }
                write_atomic(f, &vault::seal(&doc, &t.u)?).map_err(disk_error)?;
                seen = stamp(f)
            }
            // Conflicting copies already merged are moved to the local backup, they aren't lost.
            for (c, _) in &extra {
                fs::copy(
                    c,
                    self.backups.join(format!(
                        "conflitto-{}-{}",
                        vault::now(),
                        c.file_name().unwrap().to_string_lossy()
                    )),
                )
                .map_err(disk_error)?;
                fs::remove_file(c).map_err(disk_error)?
            }
            Ok::<_, Fail>(Some(seen))
        })();
        let mut i = self.l();
        if i.epoch != t.epoch {
            doc.iter_mut().for_each(vault::wipe);
            return Ok(false);
        }
        if let Some(seen) = r? {
            i.seen = seen;
            i.synced = Some(doc)
        }
        Ok(changed)
    }
    /// true if the interface has to be updated.
    pub fn sync(&self) -> bool {
        let _turn = self.turn.lock().unwrap();
        let epoch = {
            let mut i = self.l();
            if i.open.is_none() {
                return false;
            }
            if i.sync_file.is_empty() {
                let off = json!({ "state": "off" });
                let new = i.sync != off;
                i.sync = off;
                return new;
            }
            i.epoch
        };
        let r = self.sync_round();
        let mut i = self.l();
        if i.epoch != epoch {
            return false;
        }
        let (changed, state) = match r {
            Ok(c) => (c, json!({ "state": "ok" })),
            Err(Fail::Password) => (
                false,
                json!({ "state": "password", "message": tr!("Il file condiviso usa una password principale diversa") }),
            ),
            Err(Fail::Other(m)) => (false, json!({ "state": "errore", "message": m })),
        };
        let new = i.sync != state;
        i.sync = state;
        changed || new
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dir(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("plancia-rs-{n}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }
    #[test]
    fn days() {
        assert_eq!(day(0), "1970-01-01");
        assert_eq!(day(1_798_000_000_000), "2026-12-23");
        assert_eq!(day(1_709_164_800_000), "2024-02-29")
    }
    #[test]
    fn two_pcs_and_a_conflict() {
        let (d, a, b) = (dir("k"), Store::new(&dir("a")).unwrap(), Store::new(&dir("b")).unwrap());
        let f = d.join("archivio.plancia");
        let fs_ = f.to_string_lossy().into_owned();
        a.create("password-di-prova").unwrap();
        a.set_sync_file(&fs_);
        a.put(vec![json!({ "id": "1", "type": "session", "name": "uno", "nuovo": { "campo": 1 } })]).unwrap();
        a.sync();
        assert_eq!(a.sync_state()["state"], "ok");
        b.adopt(&f, "password-di-prova").unwrap();
        b.set_sync_file(&fs_);
        assert_eq!(b.get("1").unwrap()["nuovo"]["campo"], 1);
        b.remove("1").unwrap();
        b.put(vec![json!({ "id": "2", "type": "session" })]).unwrap();
        b.sync();
        assert!(a.sync());
        assert!(a.get("1").is_none() && a.get("2").is_some());
        for n in [
            "archivio (conflitto PC).plancia",
            "archivio (1).plancia",
            "archivio.sync-conflict-20261226-101500-ABCDEFG.plancia",
        ] {
            fs::copy(&f, d.join(n)).unwrap();
        }
        fs::copy(&f, d.join("archivio-vecchio.plancia")).unwrap();
        a.sync();
        assert_eq!(fs::read_dir(&d).unwrap().count(), 2);
        assert_eq!(b.unlock("sbagliata-sbagliata"), Err(Fail::Password));
        a.change_password("password-di-prova", "un'altra password").unwrap();
        b.sync();
        assert_eq!(b.sync_state()["state"], "password");
        a.lock();
        assert_eq!(a.status(), "bloccato");
        assert!(a.items("session").is_empty());
        a.unlock("un'altra password").unwrap();
        assert_eq!(a.items("session").len(), 1)
    }
    #[test]
    fn new_password_for_the_copies_too() {
        let d = dir("copie");
        let a = Store::new(&d).unwrap();
        for p in ["corta", "1234567890", "aaaaaaaaaaaa", "Password2026!", "abcdefghijkl", "qwertyuiop12"] {
            assert!(a.create(p).is_err(), "{p}")
        }
        a.create("cavallo blu tranquillo").unwrap();
        a.put(vec![json!({ "id": "1", "type": "session", "name": "uno" })]).unwrap();
        let copy = d.join("backup/archivio-2026-01-01.plancia");
        fs::copy(&a.file, &copy).unwrap();
        let odd = d.join("backup/conflitto-rotto.plancia");
        fs::write(&odd, "x").unwrap();
        assert_eq!(a.change_password("cavallo blu tranquillo", "tavolo verde rumoroso"), Ok(1));
        let e = vault::parse(&fs::read_to_string(&copy).unwrap()).unwrap();
        assert!(vault::unseal(&e, &vault::derive("cavallo blu tranquillo", &e.kdf).unwrap()).is_err());
        assert_eq!(
            vault::unseal(&e, &vault::derive("tavolo verde rumoroso", &e.kdf).unwrap()).unwrap()[0]["name"],
            "uno"
        );
        assert_eq!(fs::read_to_string(odd).unwrap(), "x");
        fs::remove_dir_all(d).unwrap()
    }
    /// If the file on the drive can't be read, the password doesn't change and neither of the two files is touched.
    #[test]
    fn password_only_if_kdrive_is_readable() {
        let (d, a) = (dir("kp"), Store::new(&dir("ap")).unwrap());
        let f = d.join("archivio.plancia");
        a.create("cavallo blu tranquillo").unwrap();
        a.set_sync_file(&f.to_string_lossy());
        a.put(vec![json!({ "id": "1", "type": "session" })]).unwrap();
        a.sync();
        let good = fs::read(&f).unwrap();
        for bad in [b"rovinato".to_vec(), {
            let b = Store::new(&dir("bp")).unwrap();
            b.create("un'altra password ancora").unwrap();
            fs::read(&b.file).unwrap()
        }] {
            fs::write(&f, &bad).unwrap();
            let here = fs::read(&a.file).unwrap();
            assert!(matches!(
                a.change_password("cavallo blu tranquillo", "tavolo verde rumoroso"),
                Err(Fail::Other(_))
            ));
            assert_eq!((fs::read(&f).unwrap(), fs::read(&a.file).unwrap()), (bad, here))
        }
        // What another PC wrote in the meantime stays.
        fs::write(&f, &good).unwrap();
        let b = Store::new(&dir("cp")).unwrap();
        b.adopt(&f, "cavallo blu tranquillo").unwrap();
        b.set_sync_file(&f.to_string_lossy());
        b.put(vec![json!({ "id": "2", "type": "session" })]).unwrap();
        b.sync();
        assert_eq!(a.change_password("cavallo blu tranquillo", "tavolo verde rumoroso"), Ok(0));
        let c = Store::new(&dir("dp")).unwrap();
        c.adopt(&f, "tavolo verde rumoroso").unwrap();
        assert_eq!(c.items("session").len(), 2);
        a.sync();
        assert_eq!(a.sync_state()["state"], "ok");
        // Drive not writable: the previous password stays, here and there.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro = |m| fs::set_permissions(&d, fs::Permissions::from_mode(m)).unwrap();
            ro(0o500);
            let r = a.change_password("tavolo verde rumoroso", "sedia gialla silenziosa");
            ro(0o700);
            if r.is_err() {
                a.lock();
                a.unlock("tavolo verde rumoroso").unwrap()
            }
        }
    }
    /// Disk full or folder gone: what was in memory stays, and it is tried again on the next round.
    #[test]
    fn merge_not_saved() {
        let (d, home) = (dir("ks"), dir("as"));
        let (a, b) = (Store::new(&home).unwrap(), Store::new(&dir("bs")).unwrap());
        let f = d.join("archivio.plancia");
        let p = f.to_string_lossy().into_owned();
        a.create("password-di-prova").unwrap();
        a.set_sync_file(&p);
        a.sync();
        b.adopt(&f, "password-di-prova").unwrap();
        b.set_sync_file(&p);
        b.put(vec![json!({ "id": "1", "type": "session" })]).unwrap();
        b.sync();
        let away = home.with_extension("via");
        fs::rename(&home, &away).unwrap();
        a.sync();
        assert_eq!(a.sync_state()["state"], "errore");
        assert!(a.get("1").is_none());
        fs::rename(&away, &home).unwrap();
        assert!(a.sync());
        assert!(a.get("1").is_some());
        a.lock();
        a.unlock("password-di-prova").unwrap();
        assert!(a.get("1").is_some())
    }
    /// A drive that doesn't answer: locking Plancia must not wait for it, and what arrives later doesn't reopen it.
    #[cfg(unix)]
    #[test]
    fn lock_while_kdrive_is_stopped() {
        let d = dir("kf");
        let a = std::sync::Arc::new(Store::new(&dir("af")).unwrap());
        let f = d.join("archivio.plancia");
        let c = std::ffi::CString::new(f.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: a valid path that ends with a zero.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        a.create("password-di-prova").unwrap();
        a.set_sync_file(&f.to_string_lossy());
        let b = a.clone();
        let job = std::thread::spawn(move || b.sync());
        std::thread::sleep(std::time::Duration::from_millis(400));
        let t = std::time::Instant::now();
        a.put(vec![json!({ "id": "1", "type": "session" })]).unwrap();
        a.lock();
        assert_eq!(a.status(), "bloccato");
        assert!(t.elapsed().as_millis() < 1000 && !job.is_finished());
        fs::write(&f, fs::read(&a.file).unwrap()).unwrap();
        assert!(!job.join().unwrap());
        assert_eq!(a.status(), "bloccato");
        assert!(a.items("session").is_empty())
    }
    /// A vault written by the old version 0.4: it must open forever, and identical.
    #[test]
    fn archive_of_the_old_version() {
        let e = vault::parse(include_str!("../fixtures/vault-0.4.plancia")).unwrap();
        let u = vault::derive("Pässword è finta", &e.kdf).unwrap();
        let items = vault::unseal(&e, &u).unwrap();
        assert_eq!(items[0]["name"], "Città 日本 \"x\"");
        assert_eq!(items[0]["campoNuovo"], json!([1, { "b": null }]));
        let e = vault::parse(&vault::seal(&items, &u).unwrap()).unwrap();
        assert_eq!(vault::unseal(&e, &u).unwrap(), items)
    }
}
