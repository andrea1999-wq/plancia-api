//! How risky a command is and which secrets to hide. The rules are in src/shared/risk.ts: here they are only read.
use fancy_regex::Regex;
use serde::Deserialize;
use std::sync::LazyLock;

#[derive(Deserialize)]
struct Rules {
    danger: Vec<String>,
    read: String,
    writes: String,
    secrets: Vec<(String, String)>,
    #[cfg(test)]
    esempi: Vec<(String, String, bool, String)>,
}
struct Compiled {
    danger: Vec<Regex>,
    read: Regex,
    writes: Regex,
    secrets: Vec<(Regex, String)>,
}
fn rules() -> Rules {
    serde_json::from_str(include_str!("../data/risks.json")).expect("regole")
}
static R: LazyLock<Compiled> = LazyLock::new(|| {
    let c = |s: &str| Regex::new(s).expect("regola");
    let r = rules();
    Compiled {
        danger: r.danger.iter().map(|x| c(x)).collect(),
        read: c(&r.read),
        writes: c(&r.writes),
        secrets: r.secrets.into_iter().map(|(x, to)| (c(&x), to.replace("$1", "${1}"))).collect(),
    }
});
static QUIET: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d?>\s*/dev/null|\d>&\d|&>\s*/dev/null").unwrap());
static SUDO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^sudo\s+(-n\s+)?").unwrap());
/// A calculation error always counts as the riskiest case.
fn hit(r: &Regex, t: &str, doubt: bool) -> bool {
    r.is_match(t).unwrap_or(doubt)
}

/// A cautious classification: it helps whoever approves, it doesn't replace reading the command.
pub fn classify(command: &str) -> &'static str {
    // The rules think in ASCII: an accented letter must not be able to hide a command.
    let c: String = command
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii() {
                c
            } else if c.is_whitespace() {
                ' '
            } else {
                '\u{1}'
            }
        })
        .collect();
    // cmd ignores ^, PowerShell ignores ` and shells join quotes: d^el and r""m count as del and rm.
    let bare = c.replace(['^', '`', '"', '\'', '\\'], "");
    if R.danger.iter().any(|r| hit(r, &c, true) || hit(r, &bare, true)) {
        return "pericoloso";
    }
    if c.contains("$(") || c.contains('`') || c.contains("<(") {
        return "modifica";
    }
    let q = QUIET.replace_all(&c, "");
    if q.contains('>') {
        return "modifica";
    }
    let mut parts = q
        .split(['|', '&', ';', '\n'])
        .map(str::trim)
        .map(|p| SUDO.replace(p, "").into_owned())
        .filter(|p| !p.is_empty())
        .peekable();
    if parts.peek().is_some() && parts.all(|p| hit(&R.read, &p, false) && !hit(&R.writes, &p, true)) {
        "lettura"
    } else {
        "modifica"
    }
}
/// Characters that could hide from whoever approves what really runs.
pub fn hidden(t: &str) -> bool {
    t.chars().any(|c| {
        c.is_control() && !matches!(c, '\t' | '\n')
            || matches!(c as u32, 0xad | 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x2069 | 0xfeff)
    })
}
/// The interactive terminal replaces !x (and ^a^b at the start of a line) with pieces of the history, even between
/// double quotes: something other than what is read would run. The exceptions allowed for double quotes and indirect
/// expansion must be complete. Outside these exceptions history expansion is refused.
pub fn recalls(t: &str) -> bool {
    // In $'…' the backslash counts before a quote too: this isn't followed here, so it isn't trusted.
    if t.contains("$'") && t.contains('!') {
        return true;
    }
    let c: Vec<char> = t.chars().collect();
    let (mut quote, mut double, mut first, mut dollar) = (None, false, true, false);
    let (mut i, mut row) = (0, 0);
    while i < c.len() {
        let was = std::mem::replace(&mut dollar, c[i] == '$');
        let next = c.get(i + 1).copied();
        match c[i] {
            '\n' => {
                first = true;
                row += 1;
                i += 1;
                continue;
            }
            '^' if first => return true,
            '\'' if !double => quote = if quote.is_none() { Some(row) } else { None },
            '"' if quote.is_none() => double = !double,
            '\\' if quote.is_none() => {
                i += 1;
                if next == Some('\n') {
                    first = true;
                    row += 1;
                    i += 1;
                    continue;
                }
            }
            '!' if quote != Some(row) => {
                let calm = next.is_none_or(|n| n.is_whitespace() || n == '=' || double && n == '"')
                    || next == Some('(') && !double;
                let last = was && next.is_some_and(|n| matches!(n, ';' | ')' | '&' | '|'));
                let named = i > 1
                    && c[i - 1] == '{'
                    && c[i - 2] == '$'
                    && !(i > 2 && c[i - 3] == '\\')
                    && next.is_some_and(|n| n.is_ascii_alphabetic() || n == '_')
                    && c[i + 1..].iter().find(|&&y| matches!(y, '}' | '\'' | '"' | '$' | '\\' | '!' | '\n'))
                        == Some(&'}');
                if !(calm || last || named) {
                    return true;
                }
            }
            _ => {}
        }
        first = false;
        i += 1
    }
    false
}
/// Is the command left halfway (open quotes, trailing backslash, a << text without the line that closes it)? The shell
/// would wait for the rest, and the next command would end up inside it.
pub fn dangling(t: &str) -> bool {
    scan(t).0
}
/// (left halfway, contains a comment)
fn scan(t: &str) -> (bool, bool) {
    let inner = t.contains("$(") || t.contains('`');
    let mut note = false;
    let c: Vec<char> = t.chars().collect();
    let (mut i, mut quote, mut ends) = (0, ' ', std::collections::VecDeque::<(String, bool)>::new());
    while i < c.len() {
        let x = c[i];
        let word =
            i == 0 || c[i - 1].is_whitespace() || matches!(c[i - 1], ';' | '&' | '|' | '(' | ')' | '<' | '>' | '`');
        match (quote, x) {
            ('"', '#') if word && inner => note = true,
            ('$', '\\') | ('"', '\\') | (' ', '\\') => {
                if i + 1 == c.len() {
                    return (true, note);
                }
                i += 1
            }
            ('$', '\'') | ('\'', '\'') | ('"', '"') => quote = ' ',
            (' ', '\'') => quote = if i > 0 && c[i - 1] == '$' { '$' } else { '\'' },
            (' ', '"') => quote = '"',
            (' ', '#') if word => {
                note = true;
                while i + 1 < c.len() && c[i + 1] != '\n' {
                    i += 1
                }
            }
            (' ', '<') if c.get(i + 1) == Some(&'<') => {
                if c.get(i + 2) == Some(&'<') {
                    i += 3;
                    continue;
                }
                i += 2;
                let tabs = c.get(i) == Some(&'-');
                if tabs {
                    i += 1
                }
                while matches!(c.get(i), Some(' ')) {
                    i += 1
                }
                let mut w = String::new();
                while let Some(&y) = c.get(i)
                    && !y.is_whitespace()
                    && !matches!(y, ';' | '&' | '|' | '<' | '>' | ')')
                {
                    if !matches!(y, '\'' | '"' | '\\') {
                        w.push(y)
                    }
                    i += 1
                }
                if !w.is_empty() && !w.starts_with(|n: char| n.is_ascii_digit()) {
                    ends.push_back((w, tabs))
                }
                continue;
            }
            (' ', '\n') if !ends.is_empty() => {
                i += 1;
                while let Some((w, tabs)) = ends.front() {
                    if i >= c.len() {
                        return (true, note);
                    }
                    let mut l = String::new();
                    while let Some(&y) = c.get(i)
                        && y != '\n'
                    {
                        l.push(y);
                        i += 1
                    }
                    i += 1;
                    if (if *tabs { l.trim_start_matches('\t') } else { &l }) == w {
                        ends.pop_front();
                    }
                }
                continue;
            }
            _ => {}
        }
        i += 1
    }
    (quote != ' ' || !ends.is_empty(), note)
}
/// A command written by the AI must mean what it reads in any shell, because Plancia doesn't know which one answers
/// (bash without UTF-8, zsh, tcsh, cmd…). Whatever changes meaning from one to the other isn't labelled: it is refused.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Unclear {
    /** Outside ASCII: without UTF-8 bash reads it as Alt keys. */
    Letters,
    /** The terminal cuts long lines. */
    Long,
    /** Not all shells recognise comments at the prompt. */
    Comment,
    /** In tcsh the history works between single quotes too. */
    Bang,
}
pub const LINE: usize = 1000;
pub const WHOLE: usize = 4000;
pub fn unclear(t: &str) -> Option<Unclear> {
    if t.chars().any(|c| c != '\n' && !(' '..='~').contains(&c)) {
        return Some(Unclear::Letters);
    }
    if t.len() > WHOLE || t.split('\n').any(|l| l.len() > LINE) {
        return Some(Unclear::Long);
    }
    let b = t.as_bytes();
    let bang = |i: usize| {
        b[i] == b'!'
            && b[..i].iter().rev().take_while(|&&c| c == b'\\').count() % 2 == 0
            && !matches!(b.get(i + 1), None | Some(b' ' | b'=' | b'\n'))
    };
    if (0..b.len()).any(bang) {
        return Some(Unclear::Bang);
    }
    scan(t).1.then_some(Unclear::Comment)
}
/// Removes the most recognisable secrets before giving the text to the AI. It can't find them all.
pub fn redact(t: &str) -> String {
    masked(t).unwrap_or_else(|| "[testo non controllabile]".into())
}
fn masked(t: &str) -> Option<String> {
    R.secrets
        .iter()
        .try_fold(t.to_string(), |t, (r, to)| r.try_replacen(&t, 0, to.as_str()).ok().map(|x| x.into_owned()))
}
/// Like `redact`, but for the log on the PC: a text made on purpose to escape the check must stay readable, otherwise
/// it would hide what was run.
pub fn logged(t: &str) -> String {
    masked(t).unwrap_or_else(|| format!("[segreti non controllati] {t}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cut_in_half() {
        for c in [
            "echo 'a",
            "echo \"a",
            "ls \\",
            "cat <<E\na",
            "cat <<'E'",
            "echo \"$(ls",
            "echo $'a\\'",
            "cat <<A <<B\na\nA\nb",
        ] {
            assert!(dangling(c), "{c}")
        }
        for c in [
            "ls",
            "echo 'a\"b'",
            "echo \"l'altro\"",
            "ls # l'altro",
            "echo a#'b'",
            "cat <<E\nl'altro\nE",
            "cat <<-'E' > f\nx\n\tE\nls",
            "cat <<A <<B\na\nA\nb\nB",
            "cat <<< 'x'",
            "echo $((1<<2))",
            "echo $'a\\'b'",
            "ls \\\n -l",
            "echo \\'",
        ] {
            assert!(!dangling(c), "{c}")
        }
    }
    #[test]
    fn shell_history() {
        for c in [
            "echo ciao!rm",
            "!!",
            "ls; !cur",
            "echo \"a !x\"",
            "^ls^rm",
            "ls\n^a^b",
            "a=\"{!-1:gs/status/stop/}\"; eval \"${a:1:-1}\"",
            "echo x{!echo}",
            "echo \"[!!]\"",
            "ls [!a]*",
            "echo ${!!}",
            "echo ${!-1}",
            "echo \\${!ls}",
            "echo $$!e",
            "echo $!e",
            "echo \"a!(x)\"",
            "echo $'\\'' !x",
            "echo 'a\n!x'",
            "# l'altro\n!x",
            "ls \\\n^a^b",
        ] {
            assert!(recalls(c), "{c}")
        }
        for c in [
            "[ ! -f x ]",
            "a != b",
            "echo 'x!y'",
            "echo \"ciao!\"",
            "echo ok!",
            "wait $!; ls",
            "wait $!",
            "echo \"$!\"",
            "echo ${!nome}",
            "echo \"${!HO*}\"",
            "ls [^a]*",
            "echo a\nls 'x!y'",
            "echo a\\!b",
            "grep ^a x",
            "find . ! -name x",
        ] {
            assert!(!recalls(c), "{c}")
        }
    }
    #[test]
    fn same_in_every_shell() {
        use Unclear::*;
        for (c, u) in [
            ("echo 'è; touch x'", Letters),
            ("ls\u{a0}x", Letters),
            ("ls\tx", Letters),
            ("echo a # ; touch x", Comment),
            ("#x\nls", Comment),
            ("echo \"$(echo a # b\n)\"", Comment),
            ("ls ;#x", Comment),
            ("echo 'x!y'", Bang),
            ("echo \"ciao!\"", Bang),
            ("$!;ls", Bang),
            ("!(a)\nls", Bang),
            ("echo \\\\!x", Bang),
        ] {
            assert_eq!(unclear(c), Some(u), "{c:?}")
        }
        for c in [
            "ls -l",
            "echo a#b ${#x} $#",
            "echo '# no' \"# no\"",
            "cat <<E\n# riga\nE",
            "[ ! -f x ]",
            "[ a != b ]",
            "awk \\!'seen[$0]++' f",
            "echo ok!",
            "a\nb",
        ] {
            assert_eq!(unclear(c), None, "{c:?}")
        }
        assert_eq!(unclear(&"x".repeat(LINE + 1)), Some(Long));
        assert_eq!(unclear(&"x".repeat(LINE)), None);
        assert_eq!(unclear(&"echo a\n".repeat(700)), Some(Long));
    }
    #[test]
    fn deleting_on_windows() {
        for c in [
            "del C:\\x",
            "erase x",
            "d^el /q x",
            "cmd /c del x",
            "cmd /c \"del x\"",
            "ls; ri x",
            "powershell -c \"ri x\"",
            "Get-ChildItem | % { ri $_ }",
            "gci | ri",
            "Re`move-Item x",
            "[IO.File]::Delete('x')",
            "rmdir C:\\x",
            "rd x",
            "vssadmin delete shadows",
            "format d:",
            "robocopy a b /MIR",
            "r\"\"m x",
            "r\\m x",
        ] {
            assert_eq!(classify(c), "pericoloso", "{c}")
        }
        for c in ["dir C:\\x", "grep -ri x .", "ls /srv/del", "rmdir vuota", "cat delete.txt"] {
            assert_ne!(classify(c), "pericoloso", "{c}")
        }
    }
    #[test]
    fn log_always_readable() {
        assert!(logged("x token=abcdef").contains("[nascosto]"));
        let t = "-----BEGIN PRIVATE KEY-----".repeat(300) + " touch /tmp/x";
        assert!(logged(&t).contains("nascosta") || logged(&t).contains("touch /tmp/x"));
        let body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n".repeat(20);
        assert!(!redact(&format!("{body}-----END OPENSSH PRIVATE KEY-----\n$ ")).contains("QUJD"))
    }
    #[test]
    fn like_the_electron_version() {
        let l = rules().esempi;
        assert!(l.len() > 100);
        for (c, risk, h, red) in l {
            assert_eq!((classify(&c), hidden(&c), redact(&c)), (&*risk, h, red), "{c:?}")
        }
    }
}
