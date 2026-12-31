//! Terminal: interprets what the server sends and keeps the screen and the lines gone by. Kotlin just draws it.
use alacritty_terminal::{
    event::{Event, EventListener},
    grid::{Dimensions, Scroll},
    index::{Column, Line},
    term::{Config, Term, TermMode, cell::Flags},
    vte::ansi::{Color, CursorShape, NamedColor, Processor, Rgb},
};
use std::sync::{Arc, Mutex};

const HISTORY: usize = 5000;
/// The same colours as the terminal on the PC.
const BACKGROUND: u32 = 0x0c0e14;
const TEXT: u32 = 0xd7dce8;
const SIXTEEN: [u32; 16] = [
    0x2e3436, 0xff7a85, 0x7fd99a, 0xf0c674, 0x7cb7ff, 0xcba6f7, 0x6fdcd2, 0xd3d7cf, 0x6b7489, 0xff9aa3, 0xa0e8b5,
    0xffdc96, 0xa3ccff, 0xdcc4fa, 0x9aebe3, 0xeeeeec,
];
pub const BOLD: i32 = 1;
pub const ITALIC: i32 = 2;
pub const UNDERLINE: i32 = 4;
pub const STRIKE: i32 = 8;
pub const WIDE: i32 = 16;

/// What a program can ask the terminal for (cursor position, type of terminal). The clipboard is never touched from
/// here.
#[derive(Clone, Default)]
struct Replies(Arc<Mutex<Vec<u8>>>);
impl EventListener for Replies {
    fn send_event(&self, e: Event) {
        if let Event::PtyWrite(t) = e {
            let mut b = self.0.lock().unwrap();
            if b.len() + t.len() < 65536 {
                b.extend_from_slice(t.as_bytes())
            }
        }
    }
}
struct ScreenSize(u16, u16);
impl Dimensions for ScreenSize {
    fn total_lines(&self) -> usize {
        self.1 as usize
    }
    fn screen_lines(&self) -> usize {
        self.1 as usize
    }
    fn columns(&self) -> usize {
        self.0 as usize
    }
}

pub struct TermScreen {
    t: Term<Replies>,
    p: Processor,
    r: Replies,
}
impl TermScreen {
    pub fn new(columns: u16, rows: u16) -> Self {
        let r = Replies::default();
        Self {
            t: Term::new(
                Config { scrolling_history: HISTORY, ..Config::default() },
                &ScreenSize(columns, rows),
                r.clone(),
            ),
            p: Processor::new(),
            r,
        }
    }
    pub fn write(&mut self, b: &[u8]) -> Vec<u8> {
        self.p.advance(&mut self.t, b);
        std::mem::take(&mut *self.r.0.lock().unwrap())
    }
    pub fn resize(&mut self, columns: u16, rows: u16) {
        self.t.resize(ScreenSize(columns, rows));
        self.t.scroll_display(Scroll::Bottom)
    }
    fn color(&self, c: Color, bright: bool) -> u32 {
        let rgb = |c: Rgb| (c.r as u32) << 16 | (c.g as u32) << 8 | c.b as u32;
        let n = match c {
            Color::Spec(c) => return rgb(c),
            Color::Indexed(i) => i as usize,
            Color::Named(n) => n as usize,
        };
        let n = if bright && n < 8 { n + 8 } else { n };
        if let Some(c) = self.t.colors()[n] {
            return rgb(c);
        }
        match n {
            0..=15 => SIXTEEN[n],
            16..=231 => {
                let n = n as u32 - 16;
                let l = |x: u32| if x == 0 { 0 } else { 55 + 40 * x };
                l(n / 36) << 16 | l(n / 6 % 6) << 8 | l(n % 6)
            }
            232..=255 => {
                let g = 8 + 10 * (n as u32 - 232);
                g << 16 | g << 8 | g
            }
            n if n == NamedColor::Background as usize => BACKGROUND,
            _ => TEXT,
        }
    }
    /// [columns, rows, history, cursor row (-1 = hidden), cursor column, modes, cursor shape, 0] and then, for each
    /// cell, [character, colour, background, style]. Modes: 1 = application arrows, 2 = protected paste, 4 = full
    /// screen program.
    pub fn render(&self, back: usize) -> Vec<i32> {
        let g = self.t.grid();
        let (w, h, history) = (self.t.columns(), self.t.screen_lines(), g.history_size());
        let up = back.min(history) as i32;
        let m = *self.t.mode();
        let p = g.cursor.point;
        let cy = p.line.0 + up;
        let visible = m.contains(TermMode::SHOW_CURSOR) && (0..h as i32).contains(&cy);
        let modes = i32::from(m.contains(TermMode::APP_CURSOR))
            | i32::from(m.contains(TermMode::BRACKETED_PASTE)) << 1
            | i32::from(m.contains(TermMode::ALT_SCREEN)) << 2;
        let shape = match self.t.cursor_style().shape {
            CursorShape::Beam => 1,
            CursorShape::Underline => 2,
            _ => 0,
        };
        let mut v = Vec::with_capacity(8 + w * h * 4);
        v.extend([
            w as i32,
            h as i32,
            history as i32,
            if visible { cy } else { -1 },
            p.column.0 as i32,
            modes,
            shape,
            0,
        ]);
        for y in 0..h as i32 {
            let r = &g[Line(y - up)];
            for x in 0..w {
                let c = &r[Column(x)];
                let f = c.flags;
                let blank = f.intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER | Flags::HIDDEN)
                    || c.c.is_control();
                let (mut a, mut b) = (self.color(c.fg, f.contains(Flags::BOLD)), self.color(c.bg, false));
                if f.contains(Flags::DIM) {
                    a = (a >> 1 & 0x7f7f7f) + (b >> 1 & 0x7f7f7f)
                }
                if f.contains(Flags::INVERSE) {
                    (a, b) = (b, a)
                }
                let style = [
                    (Flags::BOLD, BOLD),
                    (Flags::ITALIC, ITALIC),
                    (Flags::ALL_UNDERLINES, UNDERLINE),
                    (Flags::STRIKEOUT, STRIKE),
                    (Flags::WIDE_CHAR, WIDE),
                ]
                .iter()
                .filter(|(k, _)| f.intersects(*k))
                .map(|(_, n)| n)
                .sum();
                v.extend([if blank { 32 } else { c.c as i32 }, a as i32, b as i32, style])
            }
        }
        v
    }
    /// Lines wrapped because of the width come back joined; trailing spaces are removed.
    pub fn text(&self, a: (i32, i32), b: (i32, i32)) -> String {
        let (a, b) = if b < a { (b, a) } else { (a, b) };
        let g = self.t.grid();
        let (w, first, last) = (self.t.columns() as i32, -(g.history_size() as i32), self.t.screen_lines() as i32 - 1);
        let mut o = String::new();
        for y in a.0.max(first)..=b.0.min(last) {
            let r = &g[Line(y)];
            let (from, to) =
                (if y == a.0 { a.1.clamp(0, w) } else { 0 }, if y == b.0 { (b.1 + 1).clamp(0, w) } else { w });
            let mut t = String::new();
            for x in from..to {
                let c = &r[Column(x as usize)];
                if c.flags.intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER) {
                    continue;
                }
                t.push(if c.c.is_control() { ' ' } else { c.c });
                t.extend(c.zerowidth().into_iter().flatten())
            }
            if to == w && r[Column(w as usize - 1)].flags.contains(Flags::WRAPLINE) {
                o += &t
            } else {
                o += t.trim_end();
                if y < b.0.min(last) {
                    o.push('\n')
                }
            }
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cell(v: &[i32], x: usize, y: usize) -> &[i32] {
        let i = 8 + (y * v[0] as usize + x) * 4;
        &v[i..i + 4]
    }
    #[test]
    fn colours_and_cursor() {
        let mut s = TermScreen::new(10, 3);
        s.write("\x1b[31mA\x1b[0;1;7mB\x1b[0m\x1b[38;2;1;2;3mC日\x1b[0m".as_bytes());
        let v = s.render(0);
        assert_eq!(v.len(), 8 + 10 * 3 * 4);
        assert_eq!(&v[..5], &[10, 3, 0, 0, 5]);
        assert_eq!(cell(&v, 0, 0), &['A' as i32, 0xff7a85, BACKGROUND as i32, 0]);
        assert_eq!(cell(&v, 1, 0), &['B' as i32, BACKGROUND as i32, TEXT as i32, BOLD]);
        assert_eq!(cell(&v, 2, 0)[1], 0x010203);
        assert_eq!((cell(&v, 3, 0)[0], cell(&v, 3, 0)[3], cell(&v, 4, 0)[0]), ('日' as i32, WIDE, 32));
        assert_eq!(s.write(b"\x1b[6n"), b"\x1b[1;6R");
        s.write(b"\x1b[?25l\x1b[?1h\x1b[?2004h\x1b[?1049h");
        let v = s.render(0);
        assert_eq!((v[3], v[5]), (-1, 7));
        assert!(s.write(b"\x1b]52;c;?\x07").is_empty())
    }
    #[test]
    fn history_and_text() {
        let mut s = TermScreen::new(10, 3);
        for i in 0..9 {
            s.write(format!("riga {i}\r\n").as_bytes());
        }
        s.write("una riga lunga".as_bytes());
        let v = s.render(0);
        assert_eq!(v[2], 8);
        assert_eq!(s.text((1, 0), (2, 9)), "una riga lunga");
        assert_eq!(s.text((-8, 0), (-7, 3)), "riga 0\nriga");
        assert_eq!(cell(&s.render(8), 5, 0)[0], '0' as i32);
        assert_eq!(s.render(999)[..3], v[..3]);
        assert_eq!(s.text((2, 9), (1, 0)), "una riga lunga");
        s.resize(20, 5);
        assert!(s.text((-20, 0), (9, 19)).ends_with("riga 8\nuna riga lunga"));
        s.text((5, 50), (-90, -4));
    }
}
