//! Primo pacchetto RDP, uguale per PC e telefono.
/// Il nome utente viaggia in chiaro nel primo pacchetto RDP ("Cookie: mstshash=…"): il server non ne ha bisogno e si toglie.
pub fn anonymous(x: &[u8]) -> Vec<u8> {
    let mut v = x.to_vec(); if v.len() > 11 && v[11..].starts_with(b"Cookie: mstshash=") && let Some(i) = v.windows(2).position(|w| w == b"\r\n") { v.drain(11..i + 2); let n = v.len(); v[2..4].copy_from_slice(&(n as u16).to_be_bytes()); v[4] = (n - 5) as u8 } v
}

#[cfg(test)]
#[test]
fn senza_nome_utente() {
    let nego = [1, 0, 8, 0, 11, 0, 0, 0]; let make = |c: &[u8]| { let n = 11 + c.len() + 8; [&[3, 0, 0, n as u8, (n - 5) as u8, 0xe0, 0, 0, 0, 0, 0][..], c, &nego].concat() }; let bare = make(b""); assert_eq!(anonymous(&make(b"Cookie: mstshash=mario\r\n")), bare); assert_eq!(anonymous(&bare), bare); let msts = make(b"Cookie: msts=1.2.3\r\n"); assert_eq!(anonymous(&msts), msts)
}
