//! Terminale: interpreta quello che manda il server e tiene lo schermo e le righe passate. Kotlin lo disegna e basta.
use alacritty_terminal::{event::{Event, EventListener}, grid::{Dimensions, Scroll}, index::{Column, Line}, term::{Config, Term, TermMode, cell::Flags}, vte::ansi::{Color, CursorShape, NamedColor, Processor, Rgb}};
use std::sync::{Arc, Mutex};

const STORIA: usize = 5000;
/// Gli stessi colori del terminale su PC.
const FONDO: u32 = 0x0c0e14; const TESTO: u32 = 0xd7dce8;
const SEDICI: [u32; 16] = [0x2e3436, 0xff7a85, 0x7fd99a, 0xf0c674, 0x7cb7ff, 0xcba6f7, 0x6fdcd2, 0xd3d7cf, 0x6b7489, 0xff9aa3, 0xa0e8b5, 0xffdc96, 0xa3ccff, 0xdcc4fa, 0x9aebe3, 0xeeeeec];
pub const GRASSETTO: i32 = 1; pub const CORSIVO: i32 = 2; pub const SOTTOLINEATO: i32 = 4; pub const BARRATO: i32 = 8; pub const LARGO: i32 = 16;

/// Quello che un programma può chiedere al terminale (posizione del cursore, tipo di terminale). Gli appunti non si toccano mai da qui.
#[derive(Clone, Default)] struct Risposte(Arc<Mutex<Vec<u8>>>);
impl EventListener for Risposte { fn send_event(&self, e: Event) { if let Event::PtyWrite(t) = e { let mut b = self.0.lock().unwrap(); if b.len() + t.len() < 65536 { b.extend_from_slice(t.as_bytes()) } } } }
struct Misura(u16, u16);
impl Dimensions for Misura { fn total_lines(&self) -> usize { self.1 as usize } fn screen_lines(&self) -> usize { self.1 as usize } fn columns(&self) -> usize { self.0 as usize } }

pub struct Schermo { t: Term<Risposte>, p: Processor, r: Risposte }
impl Schermo {
    pub fn new(colonne: u16, righe: u16) -> Self { let r = Risposte::default(); Self { t: Term::new(Config { scrolling_history: STORIA, ..Config::default() }, &Misura(colonne, righe), r.clone()), p: Processor::new(), r } }
    pub fn scrivi(&mut self, b: &[u8]) -> Vec<u8> { self.p.advance(&mut self.t, b); std::mem::take(&mut *self.r.0.lock().unwrap()) }
    pub fn misura(&mut self, colonne: u16, righe: u16) { self.t.resize(Misura(colonne, righe)); self.t.scroll_display(Scroll::Bottom) }
    fn colore(&self, c: Color, chiaro: bool) -> u32 {
        let rgb = |c: Rgb| (c.r as u32) << 16 | (c.g as u32) << 8 | c.b as u32; let n = match c { Color::Spec(c) => return rgb(c), Color::Indexed(i) => i as usize, Color::Named(n) => n as usize };
        let n = if chiaro && n < 8 { n + 8 } else { n }; if let Some(c) = self.t.colors()[n] { return rgb(c) }
        match n {
            0..=15 => SEDICI[n], 16..=231 => { let n = n as u32 - 16; let l = |x: u32| if x == 0 { 0 } else { 55 + 40 * x }; l(n / 36) << 16 | l(n / 6 % 6) << 8 | l(n % 6) } 232..=255 => { let g = 8 + 10 * (n as u32 - 232); g << 16 | g << 8 | g }
            n if n == NamedColor::Background as usize => FONDO, _ => TESTO,
        }
    }
    /// [colonne, righe, storia, riga del cursore (-1 = nascosto), colonna del cursore, modi, forma del cursore, 0] e poi, per ogni cella, [carattere, colore, fondo, stile].
    /// Modi: 1 = frecce da applicazione, 2 = incolla protetto, 4 = programma a schermo intero.
    pub fn disegna(&self, indietro: usize) -> Vec<i32> {
        let g = self.t.grid(); let (w, h, storia) = (self.t.columns(), self.t.screen_lines(), g.history_size()); let su = indietro.min(storia) as i32; let m = *self.t.mode(); let p = g.cursor.point; let cy = p.line.0 + su;
        let visto = m.contains(TermMode::SHOW_CURSOR) && (0..h as i32).contains(&cy); let modi = i32::from(m.contains(TermMode::APP_CURSOR)) | i32::from(m.contains(TermMode::BRACKETED_PASTE)) << 1 | i32::from(m.contains(TermMode::ALT_SCREEN)) << 2;
        let forma = match self.t.cursor_style().shape { CursorShape::Beam => 1, CursorShape::Underline => 2, _ => 0 };
        let mut v = Vec::with_capacity(8 + w * h * 4); v.extend([w as i32, h as i32, storia as i32, if visto { cy } else { -1 }, p.column.0 as i32, modi, forma, 0]);
        for y in 0..h as i32 { let r = &g[Line(y - su)]; for x in 0..w {
            let c = &r[Column(x)]; let f = c.flags; let vuoto = f.intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER | Flags::HIDDEN) || c.c.is_control();
            let (mut a, mut b) = (self.colore(c.fg, f.contains(Flags::BOLD)), self.colore(c.bg, false)); if f.contains(Flags::DIM) { a = (a >> 1 & 0x7f7f7f) + (b >> 1 & 0x7f7f7f) } if f.contains(Flags::INVERSE) { (a, b) = (b, a) }
            let stile = [(Flags::BOLD, GRASSETTO), (Flags::ITALIC, CORSIVO), (Flags::ALL_UNDERLINES, SOTTOLINEATO), (Flags::STRIKEOUT, BARRATO), (Flags::WIDE_CHAR, LARGO)].iter().filter(|(k, _)| f.intersects(*k)).map(|(_, n)| n).sum();
            v.extend([if vuoto { 32 } else { c.c as i32 }, a as i32, b as i32, stile])
        } } v
    }
    /// Le righe andate a capo per la larghezza tornano unite; gli spazi in fondo si tolgono.
    pub fn testo(&self, a: (i32, i32), b: (i32, i32)) -> String {
        let (a, b) = if b < a { (b, a) } else { (a, b) }; let g = self.t.grid(); let (w, primo, ultimo) = (self.t.columns() as i32, -(g.history_size() as i32), self.t.screen_lines() as i32 - 1); let mut o = String::new();
        for y in a.0.max(primo)..=b.0.min(ultimo) {
            let r = &g[Line(y)]; let (da, fino) = (if y == a.0 { a.1.clamp(0, w) } else { 0 }, if y == b.0 { (b.1 + 1).clamp(0, w) } else { w }); let mut t = String::new();
            for x in da..fino { let c = &r[Column(x as usize)]; if c.flags.intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER) { continue } t.push(if c.c.is_control() { ' ' } else { c.c }); t.extend(c.zerowidth().into_iter().flatten()) }
            if fino == w && r[Column(w as usize - 1)].flags.contains(Flags::WRAPLINE) { o += &t } else { o += t.trim_end(); if y < b.0.min(ultimo) { o.push('\n') } }
        } o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cella(v: &[i32], x: usize, y: usize) -> &[i32] { let i = 8 + (y * v[0] as usize + x) * 4; &v[i..i + 4] }
    #[test]
    fn colori_e_cursore() {
        let mut s = Schermo::new(10, 3); s.scrivi("\x1b[31mA\x1b[0;1;7mB\x1b[0m\x1b[38;2;1;2;3mC日\x1b[0m".as_bytes()); let v = s.disegna(0); assert_eq!(v.len(), 8 + 10 * 3 * 4); assert_eq!(&v[..5], &[10, 3, 0, 0, 5]);
        assert_eq!(cella(&v, 0, 0), &['A' as i32, 0xff7a85, FONDO as i32, 0]); assert_eq!(cella(&v, 1, 0), &['B' as i32, FONDO as i32, TESTO as i32, GRASSETTO]); assert_eq!(cella(&v, 2, 0)[1], 0x010203); assert_eq!((cella(&v, 3, 0)[0], cella(&v, 3, 0)[3], cella(&v, 4, 0)[0]), ('日' as i32, LARGO, 32));
        assert_eq!(s.scrivi(b"\x1b[6n"), b"\x1b[1;6R"); s.scrivi(b"\x1b[?25l\x1b[?1h\x1b[?2004h\x1b[?1049h"); let v = s.disegna(0); assert_eq!((v[3], v[5]), (-1, 7)); assert!(s.scrivi(b"\x1b]52;c;?\x07").is_empty())
    }
    #[test]
    fn storia_e_testo() {
        let mut s = Schermo::new(10, 3); for i in 0..9 { s.scrivi(format!("riga {i}\r\n").as_bytes()); } s.scrivi("una riga lunga".as_bytes()); let v = s.disegna(0); assert_eq!(v[2], 8); assert_eq!(s.testo((1, 0), (2, 9)), "una riga lunga"); assert_eq!(s.testo((-8, 0), (-7, 3)), "riga 0\nriga");
        assert_eq!(cella(&s.disegna(8), 5, 0)[0], '0' as i32); assert_eq!(s.disegna(999)[..3], v[..3]); assert_eq!(s.testo((2, 9), (1, 0)), "una riga lunga"); s.misura(20, 5); assert!(s.testo((-20, 0), (9, 19)).ends_with("riga 8\nuna riga lunga")); s.testo((5, 50), (-90, -4));
    }
}
