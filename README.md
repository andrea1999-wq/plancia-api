<div align="center">

<img src="docs/icon.png" width="96" alt="">

# Plancia engine

**The Rust engine shared by the PC program and the Android app.**

[![Tests](https://github.com/andrea1999-wq/plancia-api/actions/workflows/tests.yml/badge.svg)](https://github.com/andrea1999-wq/plancia-api/actions/workflows/tests.yml)
![Rust](https://img.shields.io/badge/Rust-library-b7410e)
![English, German, Italian](https://img.shields.io/badge/languages-EN%20%C2%B7%20DE%20%C2%B7%20IT-2e7d32)
[![PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial-lightgrey)](LICENSE)

**English** · [Italiano](#il-motore-di-plancia)

</div>

The Rust engine shared by [Plancia for Windows and Linux](https://github.com/andrea1999-wq/plancia-windows) and [Plancia for Android](https://github.com/andrea1999-wq/plancia-android). Both include this repository as the `engine` submodule. It is a library: there is no server and nothing to host, because your data stays in one encrypted file on the drive you already use.

You only want to use Plancia? You don't need this repository:

| The family | |
|---|---|
| [plancia-windows](https://github.com/andrea1999-wq/plancia-windows) | the program for Windows and Linux · [download](https://github.com/andrea1999-wq/plancia-windows/releases/latest) |
| [plancia-android](https://github.com/andrea1999-wq/plancia-android) | the app for Android, on the same vault · [download](https://github.com/andrea1999-wq/plancia-android/releases/latest) |
| **plancia-api** | the shared engine: a library, there is no server (this one) |

## What is inside

| Part | What it does |
|---|---|
| `src/vault.rs` | encrypted vault: scrypt + AES-256-GCM |
| `src/store.rs` | local copy, daily backups, merge with the file shared between devices, item by item |
| `src/drive.rs` | finds the common drives: Google Drive, OneDrive, Dropbox, iCloud Drive, Nextcloud, kDrive and others |
| `src/vpnconf.rs` | checks WireGuard, Headscale and OpenVPN profiles, removes scripts and plugins |
| `src/risk.rs` | recognises risky commands and hides secrets |
| `android/` | bridge for the Android app: terminal and remote desktop |
| `data/` | texts in English, German and Italian, rules and the read-only scripts for the server status |

## Tests

```sh
cargo test                    # the engine
cd android && cargo test      # terminal and remote desktop
```
`data/i18n.json` and `data/risks.json` are generated in the Windows and Linux repository. Names and comments in the code are in English.

## License

Security: [SECURITY.md](SECURITY.md). [PolyForm Noncommercial 1.0.0](LICENSE): source-available, **not** open source. Free to read, build, modify, share and use for any noncommercial purpose; commercial use isn't allowed.

---

<div align="center">

<img src="docs/icon.png" width="96" alt="">

# Il motore di Plancia

**Il motore in Rust comune al programma per PC e all’app Android.**

[![Tests](https://github.com/andrea1999-wq/plancia-api/actions/workflows/tests.yml/badge.svg)](https://github.com/andrea1999-wq/plancia-api/actions/workflows/tests.yml)
![Rust](https://img.shields.io/badge/Rust-library-b7410e)
![English, German, Italian](https://img.shields.io/badge/languages-EN%20%C2%B7%20DE%20%C2%B7%20IT-2e7d32)
[![PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial-lightgrey)](LICENSE)

[English](#plancia-engine) · **Italiano**

</div>

Il motore in Rust comune a [Plancia per Windows e Linux](https://github.com/andrea1999-wq/plancia-windows) e [Plancia per Android](https://github.com/andrea1999-wq/plancia-android). Tutti e due includono questo repository come sottomodulo `engine`. È una libreria: non c'è un server e non c'è niente da ospitare, perché i dati restano in un solo file cifrato sul drive che si usa già.

Vuoi solo usare Plancia? Questo repository non ti serve:

| La famiglia | |
|---|---|
| [plancia-windows](https://github.com/andrea1999-wq/plancia-windows) | il programma per Windows e Linux · [scarica](https://github.com/andrea1999-wq/plancia-windows/releases/latest) |
| [plancia-android](https://github.com/andrea1999-wq/plancia-android) | l’app per Android, sullo stesso archivio · [scarica](https://github.com/andrea1999-wq/plancia-android/releases/latest) |
| **plancia-api** | il motore comune: una libreria, non c’è un server (questo) |

## Che cosa contiene

| Parte | Che cosa fa |
|---|---|
| `src/vault.rs` | archivio cifrato: scrypt + AES-256-GCM |
| `src/store.rs` | copia locale, copie giornaliere, unione con il file condiviso fra i dispositivi, elemento per elemento |
| `src/drive.rs` | trova i drive più comuni: Google Drive, OneDrive, Dropbox, iCloud Drive, Nextcloud, kDrive e altri |
| `src/vpnconf.rs` | controlla i profili WireGuard, Headscale e OpenVPN, toglie script e plugin |
| `src/risk.rs` | riconosce i comandi rischiosi e nasconde i segreti |
| `android/` | ponte per l'app Android: terminale e desktop remoto |
| `data/` | testi in italiano, inglese e tedesco, regole e script di sola lettura per lo stato dei server |

`data/i18n.json` e `data/risks.json` si creano nel repository per Windows e Linux.

## Licenza

Sicurezza: [SECURITY.md](SECURITY.md#italiano). [PolyForm Noncommercial 1.0.0](LICENSE): il codice si può leggere, compilare, modificare, condividere e usare gratis, ma non per scopi commerciali.
