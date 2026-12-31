//! A WireGuard profile from the input, checked and written the way the phone's VPN engine wants it. Used by the network
//! tests.
fn main() -> Result<(), String> {
    let t = std::io::read_to_string(std::io::stdin()).map_err(|e| e.to_string())?;
    print!("{}", plancia_motore::vpnconf::for_phone(&plancia_motore::vpnconf::parse_wg(&t)?));
    Ok(())
}
