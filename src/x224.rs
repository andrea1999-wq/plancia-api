//! Primi pacchetti RDP, uguali per PC e telefono.
/// Versione del client dichiarata al server, la stessa di FreeRDP. Con un numero basso xrdp non segnala il cambio di misura.
pub const BUILD: u32 = 18363;
/// Il nome utente viaggia in chiaro nel primo pacchetto RDP ("Cookie: mstshash=…"): il server non ne ha bisogno e si toglie.
pub fn anonymous(x: &[u8]) -> Vec<u8> {
    let mut v = x.to_vec(); if v.len() > 11 && v[11..].starts_with(b"Cookie: mstshash=") && let Some(i) = v.windows(2).position(|w| w == b"\r\n") { v.drain(11..i + 2); let n = v.len(); v[2..4].copy_from_slice(&(n as u16).to_be_bytes()); v[4] = (n - 5) as u8 } v
}

/// IronRDP dichiara "versione 0": xrdp la prende per un programma di vent'anni fa e, quando il desktop cambia misura, non lo dice al client (`libxrdp_reset`, build <= 419).
/// Scrive nel primo pacchetto MCS (Connect Initial, blocco CS_CORE) un numero di oggi. `true` = pacchetto trovato.
pub fn modern(d: &mut [u8]) -> bool {
    if d.len() < 9 || d[0] != 3 || d[4..9] != [2, 0xf0, 0x80, 0x7f, 0x65] { return false }
    // Dopo "Duca" c'è una lunghezza di uno o due byte, poi i blocchi del client: il primo è CS_CORE.
    if let Some(k) = d.windows(4).position(|w| w == b"Duca") && let Some(c) = [k + 5, k + 6].into_iter().find(|&c| d.get(c..c + 2) == Some(&[1, 0xc0])) && let Some(b) = d.get_mut(c + 20..c + 24) && u32::from_le_bytes([b[0], b[1], b[2], b[3]]) <= 419 { b.copy_from_slice(&BUILD.to_le_bytes()) }
    true
}

/// Quanto si può tenere da parte: uno schermo 4K a colori pieni sta sotto i 34 MB.
const HELD: usize = 64 << 20;
#[derive(Default, Clone, Copy, PartialEq)] enum Wait { #[default] Nothing, Demand, Font }
#[derive(PartialEq)] enum Kind { Deactivate, Demand, Font, /** Ammesso durante la ripartenza. */ Step, Other }
/// Quando il desktop cambia misura il server "riparte" (Deactivate All … Font Map). xrdp in mezzo continua a mandare disegni e canali, e IronRDP in quel momento li prende per un errore e chiude.
/// Qui si tengono da parte e si consegnano, nello stesso ordine, appena la ripartenza è finita. Va usato solo dopo il Connect Initial: da lì in poi il server manda pacchetti RDP interi.
#[derive(Default)] pub struct Restart { buf: Vec<u8>, io: Option<u16>, wait: Wait, held: Vec<Vec<u8>>, size: usize, off: bool }
impl Restart {
    /// Byte arrivati dal server; restituisce i pacchetti interi da passare avanti.
    pub fn push(&mut self, d: &[u8]) -> Vec<u8> {
        if self.off { return d.to_vec() } self.buf.extend_from_slice(d); let (mut out, mut at) = (vec![], 0);
        loop { match length(&self.buf[at..]) { Ok(Some(n)) if self.buf.len() - at >= n => { let f = self.buf[at..at + n].to_vec(); at += n; self.frame(f, &mut out) } Ok(_) => break, Err(()) => { self.off = true; break } } }
        self.buf.drain(..at);
        // Qualcosa che non è RDP, o troppo da tenere: da qui in poi passa tutto com'è.
        if self.off || self.size > HELD { self.off = true; for f in std::mem::take(&mut self.held) { out.extend(f) } out.append(&mut self.buf) }
        out
    }
    fn frame(&mut self, f: Vec<u8>, out: &mut Vec<u8>) {
        match (self.wait, self.kind(&f)) {
            (Wait::Nothing, k) => { if k == Kind::Deactivate { self.wait = Wait::Demand } out.extend(f) }
            (Wait::Demand, Kind::Demand) => { self.wait = Wait::Font; out.extend(f) }
            (_, Kind::Step) => out.extend(f),
            // Fra le cose tenute da parte può esserci già il cambio di misura successivo: si ricomincia da lì.
            (Wait::Font, Kind::Font) => { self.wait = Wait::Nothing; out.extend(f); self.size = 0; for f in std::mem::take(&mut self.held) { self.frame(f, out) } }
            _ => { self.size += f.len(); self.held.push(f) }
        }
    }
    fn kind(&mut self, f: &[u8]) -> Kind {
        if f[0] != 3 || f.len() < 8 || f[4..7] != [2, 0xf0, 0x80] { return Kind::Other } if f[7] == 0x21 { return Kind::Step /* il server saluta e chiude */ } if f[7] != 0x68 || f.len() < 14 { return Kind::Other }
        let channel = u16::from_be_bytes([f[10], f[11]]); let u = &f[if f[13] & 0x80 != 0 { 15 } else { 14 }.min(f.len())..]; if u.len() < 6 { return Kind::Other } let kind = u16::from_le_bytes([u[2], u[3]]);
        // Il canale principale è quello del primo Demand Active; sugli altri gli stessi byte vogliono dire altro.
        if self.io.is_none() && kind == 0x11 && usize::from(u16::from_le_bytes([u[0], u[1]])) == u.len() { self.io = Some(channel) } if self.io != Some(channel) { return Kind::Other }
        match (kind, u.get(14)) { (0x16, _) => Kind::Deactivate, (0x11, _) => Kind::Demand, (0x17, Some(40)) => Kind::Font, (0x17, Some(20 | 31 | 47 | 54 | 55)) => Kind::Step, _ => Kind::Other }
    }
}
/// Lunghezza del pacchetto che comincia qui (TPKT o Fast-Path). None = servono altri byte.
fn length(b: &[u8]) -> Result<Option<usize>, ()> {
    let n = match b { [] | [_] => return Ok(None), [3, ..] => { let Some(x) = b.get(2..4) else { return Ok(None) }; usize::from(u16::from_be_bytes([x[0], x[1]])) } [a, ..] if a & 3 != 0 => return Err(()), [_, l, ..] if l & 0x80 == 0 => usize::from(*l), [_, l, rest @ ..] => { let Some(x) = rest.first() else { return Ok(None) }; usize::from(l & 0x7f) << 8 | usize::from(*x) } };
    if n < if b[0] == 3 { 7 } else { 3 } { Err(()) } else { Ok(Some(n)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn mcs(channel: u16, u: &[u8]) -> Vec<u8> { let mut b = vec![2, 0xf0, 0x80, 0x68, 0, 3]; b.extend(channel.to_be_bytes()); b.push(0x70); if u.len() > 127 { b.push(0x80 | (u.len() >> 8) as u8) } b.push(u.len() as u8); b.extend(u); let mut p = vec![3, 0]; p.extend((b.len() as u16 + 4).to_be_bytes()); p.extend(b); p }
    fn control(kind: u16, body: &[u8]) -> Vec<u8> { let mut u = (body.len() as u16 + 6).to_le_bytes().to_vec(); u.extend(kind.to_le_bytes()); u.extend([0xea, 3]); u.extend(body); mcs(1003, &u) }
    fn data(kind: u8, n: usize) -> Vec<u8> { let mut b = vec![0, 0, 1, 0, 0, 1, 0, 0, kind, 0, 0, 0]; b.resize(12 + n, 7); control(0x17, &b) }
    fn fast(n: u8) -> Vec<u8> { let mut v = vec![0, n]; v.resize(n as usize, n); v }
    #[test]
    fn ripartenza_in_ordine() {
        let (off, demand, sync, ctl, font, draw, more, chan) = (control(0x16, &[0; 6]), control(0x11, &[1; 300]), data(31, 4), data(20, 8), data(40, 8), data(2, 500), fast(90), mcs(1005, &[9; 40]));
        // Fuori da una ripartenza passa tutto com'è, anche a pezzi.
        let plain = [&demand[..], &sync, &font, &draw, &more, &chan].concat(); for step in [1, 7, 4096] { let mut r = Restart::default(); assert_eq!(plain.chunks(step).flat_map(|c| r.push(c)).collect::<Vec<_>>(), plain) }
        // Disegni e canali arrivati in mezzo escono dopo, nello stesso ordine; anche se intanto il desktop cambia misura un'altra volta.
        let mess = [&off[..], &more, &demand, &draw, &sync, &chan, &ctl, &off, &demand, &more, &font].concat(); let tidy = [&off[..], &demand, &sync, &ctl, &font, &more, &draw, &chan, &off, &demand].concat();
        for step in [1, 13, 9999] { let mut r = Restart::default(); r.push(&demand); assert_eq!(mess.chunks(step).flat_map(|c| r.push(c)).collect::<Vec<_>>(), tidy); assert_eq!(r.push(&font), [&font[..], &more].concat()); assert_eq!(r.push(&draw), draw) }
    }
    #[test]
    fn mai_bloccato() {
        // Byte che non sono RDP, o un server che riparte e non finisce mai: passa tutto, niente resta fermo né cresce senza limite.
        let mut r = Restart::default(); assert_eq!(r.push(&[1, 2, 3]), [1, 2, 3]); assert_eq!(r.push(b"ciao"), b"ciao");
        let (demand, off, big) = (control(0x11, &[1; 30]), control(0x16, &[0; 6]), data(2, 16000)); let mut r = Restart::default(); r.push(&demand); r.push(&off); let mut n = 0; while r.push(&big).is_empty() { n += 1; assert!(n < 5000) } assert!(n > 4000); assert_eq!(r.push(&big), big);
        // Su un altro canale gli stessi byte non sono una ripartenza.
        let mut r = Restart::default(); r.push(&demand); let fake = mcs(1005, &[12, 0, 0x16, 0, 0, 0, 0, 0, 0, 0, 0, 0]); r.push(&fake); assert_eq!(r.push(&big), big);
        for x in [&[3u8, 0, 0, 7, 2, 0xf0, 0x80][..], &[3, 0, 0, 8, 2, 0xf0, 0x80, 0x68], &[3, 0, 0, 14, 2, 0xf0, 0x80, 0x68, 0, 0, 0, 0, 0, 0x80], &[0, 3, 1]] { assert_eq!(Restart::default().push(x), x) }
        for x in [&[3u8, 0, 0, 4][..], &[0, 0], &[0, 0x80, 0]] { assert_eq!(Restart::default().push(x), x) }
    }
    #[test]
    fn versione_di_oggi() {
        let make = |wide: bool, build: u32| { let mut c = vec![1, 0xc0, 216, 0, 4, 0, 8, 0, 0, 5, 0, 3, 1, 0xca, 3, 0xaa, 0x10, 4, 0, 0]; c.extend(build.to_le_bytes()); c.resize(216, 0); let mut b = vec![3, 0, 0, 0, 2, 0xf0, 0x80, 0x7f, 0x65, 0x82, 1, 1]; b.extend(b"Duca"); if wide { b.push(0x81) } b.push(8); b.extend(c); let n = b.len() as u16; b[2..4].copy_from_slice(&n.to_be_bytes()); b };
        for wide in [false, true] { let mut p = make(wide, 0); assert!(modern(&mut p)); assert_eq!(p, make(wide, BUILD)); let mut p = make(wide, 22621); assert!(modern(&mut p)); assert_eq!(p, make(wide, 22621)) }
        for x in [vec![], vec![0x30, 5, 1, 2], make(true, 0)[..30].to_vec()] { let mut y = x.clone(); modern(&mut y); assert_eq!(x, y) }
    }
}

#[cfg(test)]
#[test]
fn senza_nome_utente() {
    let nego = [1, 0, 8, 0, 11, 0, 0, 0]; let make = |c: &[u8]| { let n = 11 + c.len() + 8; [&[3, 0, 0, n as u8, (n - 5) as u8, 0xe0, 0, 0, 0, 0, 0][..], c, &nego].concat() }; let bare = make(b""); assert_eq!(anonymous(&make(b"Cookie: mstshash=mario\r\n")), bare); assert_eq!(anonymous(&bare), bare); let msts = make(b"Cookie: msts=1.2.3\r\n"); assert_eq!(anonymous(&msts), msts)
}
