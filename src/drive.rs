//! Folders of the most common drives already on this PC, and the names they give to conflicting copies.
//! Plancia talks to no service: it writes an encrypted file in the folder, and the drive's own program takes it to the
//! other devices.
use serde_json::Value;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

pub struct Drive {
    pub name: &'static str,
    pub dir: PathBuf,
}
impl Drive {
    /// Where the vault is (or will be): a "Plancia" folder inside the drive.
    pub fn file(&self) -> PathBuf {
        self.dir.join("Plancia").join("archivio.plancia")
    }
}

/// Names of the main folder when the drive's program creates one in the user's folder.
const HOME: [(&str, &[&str]); 11] = [
    (
        "Google Drive",
        &["Google Drive/My Drive", "Google Drive/Il mio Drive", "Google Drive/Meine Ablage", "Google Drive"],
    ),
    ("OneDrive", &["OneDrive"]),
    ("Dropbox", &["Dropbox"]),
    ("iCloud Drive", &["iCloudDrive"]),
    ("Nextcloud", &["Nextcloud"]),
    ("ownCloud", &["ownCloud"]),
    ("kDrive", &["kDrive"]),
    ("Proton Drive", &["Proton Drive"]),
    ("MEGA", &["MEGA"]),
    ("pCloud", &["pCloudDrive"]),
    ("Syncthing", &["Sync"]),
];
/// Google Drive for desktop creates a disk of its own; the folder's name follows the language.
const DISK: [&str; 3] = ["My Drive", "Il mio Drive", "Meine Ablage"];

/// Dropbox itself writes down where it keeps the folder.
fn dropbox(info: &Path) -> Vec<PathBuf> {
    let Some(v) = fs::read_to_string(info).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) else {
        return vec![];
    };
    ["personal", "business"].iter().filter_map(|k| v[k]["path"].as_str().map(PathBuf::from)).collect()
}

/// The drives found, without duplicates. `home` is the user's folder.
pub fn find(home: &Path) -> Vec<Drive> {
    let mut l: Vec<Drive> = vec![];
    let mut add = |name: &'static str, dir: PathBuf| {
        if dir.is_dir() && !l.iter().any(|d| d.dir == dir) {
            l.push(Drive { name, dir })
        }
    };
    for f in [
        Some(home.join(".dropbox/info.json")),
        env::var_os("APPDATA").map(|d| Path::new(&d).join("Dropbox/info.json")),
        env::var_os("LOCALAPPDATA").map(|d| Path::new(&d).join("Dropbox/info.json")),
    ]
    .into_iter()
    .flatten()
    {
        for d in dropbox(&f) {
            add("Dropbox", d)
        }
    }
    if cfg!(windows) {
        for k in ["OneDriveConsumer", "OneDriveCommercial", "OneDrive"] {
            if let Some(d) = env::var_os(k) {
                add("OneDrive", d.into())
            }
        }
        // A and B are the old floppy disks: asking for them can make one wait. P is pCloud's disk.
        for c in 'D'..='Z' {
            for n in DISK {
                add("Google Drive", PathBuf::from(format!("{c}:\\{n}")))
            }
        }
    }
    for (name, dirs) in HOME {
        if let Some(d) = dirs.iter().map(|d| home.join(d)).find(|d| d.is_dir()) {
            add(name, d)
        }
    }
    l
}

/// `rest` is what a name has more than the vault's, without the extension. `pc` is this PC's name. Dropbox, Nextcloud,
/// ownCloud, kDrive and Syncthing write "conflict" (or its translation); Google Drive puts "(1)"; OneDrive adds the
/// PC's name, and each PC only deals with its own copies.
pub fn is_conflict(rest: &str, pc: &str) -> bool {
    let t = rest.to_lowercase();
    if ["conflict", "conflitto", "konflikt"].iter().any(|x| t.contains(x)) {
        return true;
    }
    if let Some(n) = t.trim_start().strip_prefix('(').and_then(|x| x.strip_suffix(')')) {
        return (1..=2).contains(&n.len()) && n.bytes().all(|c| c.is_ascii_digit());
    }
    let pc = pc.to_lowercase();
    !pc.is_empty()
        && t.strip_prefix('-').and_then(|x| x.strip_prefix(&*pc)).is_some_and(|x| {
            x.is_empty() || x.strip_prefix('-').is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        })
}
/// This PC's name as used by OneDrive, which only exists on Windows.
pub fn pc() -> String {
    env::var("COMPUTERNAME").unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn conflicting_copies() {
        for r in [
            " (conflicted copy 2026-12-26 101500)",
            " (Copia in conflitto di PC 2026-12-26)",
            " (In Konflikt stehende Kopie)",
            "_conflict_20261221_1",
            ".sync-conflict-20261226-101500-ABCDEFG",
            " (1)",
            "(12)",
            "-UFFICIO",
            "-ufficio-2",
        ] {
            assert!(is_conflict(r, "UFFICIO"), "{r}")
        }
        for r in ["", "-2026-12-26", "-vecchio", " (copia mia)", " (2026)", " ()", "-ALTRO", "-UFFICIO2", "-UFFICIO-x"]
        {
            assert!(!is_conflict(r, "UFFICIO"), "{r}")
        }
        assert!(!is_conflict("-", "") && !is_conflict("-PC", ""))
    }
    #[test]
    fn drives_found() {
        let h = env::temp_dir().join(format!("plancia-drive-{}", uuid::Uuid::new_v4()));
        for d in ["kDrive", "Nextcloud", "Google Drive/Il mio Drive", "altrove/Dropbox", ".dropbox"] {
            fs::create_dir_all(h.join(d)).unwrap()
        }
        fs::write(
            h.join(".dropbox/info.json"),
            serde_json::json!({ "personal": { "path": h.join("altrove/Dropbox") } }).to_string(),
        )
        .unwrap();
        let l = find(&h);
        let at = |n: &str| l.iter().find(|d| d.name == n && d.dir.starts_with(&h)).map(|d| d.dir.clone());
        assert_eq!(at("Google Drive"), Some(h.join("Google Drive/Il mio Drive")));
        assert_eq!(at("Dropbox"), Some(h.join("altrove/Dropbox")));
        assert!(at("kDrive").is_some() && at("Nextcloud").is_some() && at("MEGA").is_none());
        fs::remove_dir_all(h).unwrap()
    }
}
