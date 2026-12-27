//! Il testo per il motore Headscale del telefono: SERVER SEGRETO CHIAVE NOME. Serve alle prove di rete.
fn main() -> Result<(), String> {
    let a: Vec<_> = std::env::args().skip(1).collect(); let [server, secret, key, device] = &a[..] else { return Err("uso: SERVER SEGRETO CHIAVE NOME".into()) };
    print!("{}", plancia_motore::vpnconf::headscale(server, secret, key, device)?); Ok(())
}
