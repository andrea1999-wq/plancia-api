//! Un profilo WireGuard dall'ingresso, controllato e scritto come lo vuole il motore VPN del telefono. Serve alle prove di rete.
fn main() -> Result<(), String> {
    let t = std::io::read_to_string(std::io::stdin()).map_err(|e| e.to_string())?;
    print!("{}", plancia_motore::vpnconf::telefono(&plancia_motore::vpnconf::parse_wg(&t)?)); Ok(())
}
