//! Which saved servers can answer at the same address: the same rules as src-tauri/src/ident.rs of the PC. The rest of
//! them is in android/kotlin/it/plancia/app/ServerPath.kt.
use crate::cert::bare;
use serde_json::Value;

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn family(x: &Value) -> &str {
    match s(x, "kind") {
        "ssh" | "sftp" | "mosh" => "hk",
        k => k,
    }
}
/// Same group and same way: it is the same server saved twice (for example SSH and SFTP).
fn together(a: &Value, b: &Value) -> bool {
    ["folder", "vpnId", "jumpId"].iter().all(|k| s(a, k) == s(b, k))
}
/// Group and name of a session, for the questions.
pub fn place(x: &Value) -> String {
    if s(x, "folder").is_empty() {
        s(x, "name").into()
    } else {
        format!("{} / {}", s(x, "folder").replace('/', " / "), s(x, "name"))
    }
}
/// Another saved server at this address, but elsewhere, among those that count: nobody knows which of the two answers.
/// Capitals and brackets make no difference here, because they don't for a CA either.
pub fn rival(all: &[Value], x: &Value, counts: impl Fn(&Value) -> bool) -> Option<String> {
    let address = |y: &Value| (family(y).to_string(), bare(s(y, "host")).to_lowercase(), y["port"].clone());
    let same = |y: &&Value| y["id"] != x["id"] && address(y) == address(x);
    all.iter().filter(same).find(|y| !together(x, y) && counts(y)).map(place)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn who_else_can_answer() {
        let x = |id: &str, kind: &str, folder: &str, host: &str| json!({ "id": id, "name": format!("DC-{id}"), "kind": kind, "host": host, "port": 22, "folder": folder });
        let (a, b, files) = (x("a", "ssh", "A", "srv"), x("b", "ssh", "B", "srv"), x("c", "sftp", "A", "srv"));
        let all = [a.clone(), b, files.clone()];
        assert_eq!(rival(&all, &a, |_| true).as_deref(), Some("B / DC-b"));
        assert_eq!(rival(&all, &a, |y| s(y, "folder") == "A"), None);
        assert_eq!(rival(&all[..1], &files, |_| true), None);
        for (one, other) in [("DC01", "dc01"), ("fd00::1", "[FD00::1]")] {
            let (g, h) = (x("g", "ssh", "E", one), x("h", "mosh", "F", other));
            assert_eq!(rival(&[g, h.clone()], &h, |_| true).as_deref(), Some("E / DC-g"))
        }
    }
}
