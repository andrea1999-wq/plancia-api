//! Cartelle dei drive più comuni già presenti su questo PC, e i nomi che danno alle copie in conflitto.
//! Plancia non parla con nessun servizio: scrive un file cifrato nella cartella, il programma del drive lo porta sugli altri dispositivi.
use serde_json::Value;
use std::{env, fs, path::{Path, PathBuf}};

pub struct Drive { pub name: &'static str, pub dir: PathBuf }
impl Drive {
    /// Dove sta (o andrà) l'archivio: una cartella "Plancia" dentro il drive.
    pub fn file(&self) -> PathBuf { self.dir.join("Plancia").join("archivio.plancia") }
}

/// Nomi della cartella principale quando il programma del drive ne crea una nella cartella dell'utente.
const HOME: [(&str, &[&str]); 11] = [
    ("Google Drive", &["Google Drive/My Drive", "Google Drive/Il mio Drive", "Google Drive/Meine Ablage", "Google Drive"]), ("OneDrive", &["OneDrive"]), ("Dropbox", &["Dropbox"]), ("iCloud Drive", &["iCloudDrive"]), ("Nextcloud", &["Nextcloud"]), ("ownCloud", &["ownCloud"]),
    ("kDrive", &["kDrive"]), ("Proton Drive", &["Proton Drive"]), ("MEGA", &["MEGA"]), ("pCloud", &["pCloudDrive"]), ("Syncthing", &["Sync"]),
];
/// Google Drive per PC crea un disco a parte; il nome della cartella segue la lingua.
const DISK: [&str; 3] = ["My Drive", "Il mio Drive", "Meine Ablage"];

/// Dropbox scrive da sé dove tiene la cartella.
fn dropbox(info: &Path) -> Vec<PathBuf> {
    let Some(v) = fs::read_to_string(info).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) else { return vec![] };
    ["personal", "business"].iter().filter_map(|k| v[k]["path"].as_str().map(PathBuf::from)).collect()
}

/// I drive trovati, senza doppioni. `home` è la cartella dell'utente.
pub fn find(home: &Path) -> Vec<Drive> {
    let mut l: Vec<Drive> = vec![]; let mut add = |name: &'static str, dir: PathBuf| if dir.is_dir() && !l.iter().any(|d| d.dir == dir) { l.push(Drive { name, dir }) };
    for f in [Some(home.join(".dropbox/info.json")), env::var_os("APPDATA").map(|d| Path::new(&d).join("Dropbox/info.json")), env::var_os("LOCALAPPDATA").map(|d| Path::new(&d).join("Dropbox/info.json"))].into_iter().flatten() { for d in dropbox(&f) { add("Dropbox", d) } }
    if cfg!(windows) {
        for k in ["OneDriveConsumer", "OneDriveCommercial", "OneDrive"] { if let Some(d) = env::var_os(k) { add("OneDrive", d.into()) } }
        // A e B sono i vecchi dischetti: chiederli può far aspettare. P è il disco di pCloud.
        for c in 'D'..='Z' { for n in DISK { add("Google Drive", PathBuf::from(format!("{c}:\\{n}"))) } }
    }
    for (name, dirs) in HOME { if let Some(d) = dirs.iter().map(|d| home.join(d)).find(|d| d.is_dir()) { add(name, d) } }
    l
}

/// `rest` è quello che un nome ha in più rispetto all'archivio, senza estensione. `pc` è il nome di questo PC.
/// Dropbox, Nextcloud, ownCloud, kDrive e Syncthing scrivono "conflict" (o la traduzione); Google Drive mette "(1)"; OneDrive aggiunge il nome del PC, e ogni PC sistema solo le sue copie.
pub fn is_conflict(rest: &str, pc: &str) -> bool {
    let t = rest.to_lowercase(); if ["conflict", "conflitto", "konflikt"].iter().any(|x| t.contains(x)) { return true }
    if let Some(n) = t.trim_start().strip_prefix('(').and_then(|x| x.strip_suffix(')')) { return (1..=2).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit()) }
    let pc = pc.to_lowercase(); !pc.is_empty() && t.strip_prefix('-').and_then(|x| x.strip_prefix(&*pc)).is_some_and(|x| x.is_empty() || x.strip_prefix('-').is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit())))
}
/// Nome di questo PC come lo usa OneDrive, che esiste solo su Windows.
pub fn pc() -> String { env::var("COMPUTERNAME").unwrap_or_default() }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copie_in_conflitto() {
        for r in [" (conflicted copy 2026-12-26 101500)", " (Copia in conflitto di PC 2026-12-26)", " (In Konflikt stehende Kopie)", "_conflict_20261221_1", ".sync-conflict-20261226-101500-ABCDEFG", " (1)", "(12)", "-UFFICIO", "-ufficio-2"] { assert!(is_conflict(r, "UFFICIO"), "{r}") }
        for r in ["", "-2026-12-26", "-vecchio", " (copia mia)", " (2026)", " ()", "-ALTRO", "-UFFICIO2", "-UFFICIO-x"] { assert!(!is_conflict(r, "UFFICIO"), "{r}") } assert!(!is_conflict("-", "") && !is_conflict("-PC", ""))
    }
    #[test]
    fn drive_trovati() {
        let h = env::temp_dir().join(format!("plancia-drive-{}", uuid::Uuid::new_v4())); for d in ["kDrive", "Nextcloud", "Google Drive/Il mio Drive", "altrove/Dropbox", ".dropbox"] { fs::create_dir_all(h.join(d)).unwrap() }
        fs::write(h.join(".dropbox/info.json"), serde_json::json!({ "personal": { "path": h.join("altrove/Dropbox") } }).to_string()).unwrap();
        let l = find(&h); let at = |n: &str| l.iter().find(|d| d.name == n && d.dir.starts_with(&h)).map(|d| d.dir.clone()); assert_eq!(at("Google Drive"), Some(h.join("Google Drive/Il mio Drive"))); assert_eq!(at("Dropbox"), Some(h.join("altrove/Dropbox"))); assert!(at("kDrive").is_some() && at("Nextcloud").is_some() && at("MEGA").is_none());
        fs::remove_dir_all(h).unwrap()
    }
}
