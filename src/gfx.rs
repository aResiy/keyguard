use std::collections::HashMap;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::*;

pub type Rgb = (u8, u8, u8);

pub mod pal {
    use super::Rgb;
    pub const VOID: Rgb = (6, 8, 13);
    pub const PANEL: Rgb = (11, 14, 21);
    pub const LINE: Rgb = (82, 54, 36);
    pub const RUST: Rgb = (138, 58, 22);
    pub const ORANGE: Rgb = (255, 107, 26);
    pub const AMBER: Rgb = (255, 166, 48);
    pub const SAND: Rgb = (255, 217, 150);
    pub const TEXT: Rgb = (240, 224, 198);
    pub const MUTED: Rgb = (140, 124, 108);
    pub const TEAL: Rgb = (38, 226, 214);
    pub const TEAL_D: Rgb = (18, 92, 98);
    pub const PINK: Rgb = (255, 46, 136);
}

pub fn mix(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t) as u8;
    (f(a.0, b.0), f(a.1, b.1), f(a.2, b.2))
}

#[derive(Clone, Copy)]
pub struct Cell { pub ch: char, pub fg: Rgb, pub bg: Rgb }

pub struct Grid { pub cols: usize, pub rows: usize, pub cells: Vec<Cell> }

impl Grid {
    pub fn new(cols: usize, rows: usize) -> Self {
        Self { cols, rows, cells: vec![Cell { ch: ' ', fg: pal::TEXT, bg: pal::VOID }; cols * rows] }
    }
    pub fn clear(&mut self) { self.cells.fill(Cell { ch: ' ', fg: pal::TEXT, bg: pal::VOID }); }
    pub fn put(&mut self, x: usize, y: usize, ch: char, fg: Rgb) {
        if x < self.cols && y < self.rows {
            let c = &mut self.cells[y * self.cols + x];
            c.ch = ch; c.fg = fg;
        }
    }
    pub fn text(&mut self, x: usize, y: usize, s: &str, fg: Rgb) -> usize {
        let mut i = x;
        for ch in s.chars() { self.put(i, y, ch, fg); i += 1; }
        i
    }
    pub fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, bg: Rgb) {
        for r in y..(y + h).min(self.rows) {
            for q in x..(x + w).min(self.cols) {
                let c = &mut self.cells[r * self.cols + q];
                c.ch = ' '; c.bg = bg;
            }
        }
    }
    pub fn frame(&mut self, x: usize, y: usize, w: usize, h: usize, col: Rgb, title: &str, title_col: Rgb) {
        self.fill(x, y, w, h, pal::PANEL);
        for q in x..x + w { self.put(q, y, '-', col); self.put(q, y + h - 1, '-', col); }
        for r in y..y + h { self.put(x, r, '|', col); self.put(x + w - 1, r, '|', col); }
        for (q, r) in [(x, y), (x + w - 1, y), (x, y + h - 1), (x + w - 1, y + h - 1)] {
            self.put(q, r, '+', col);
        }
        if !title.is_empty() {
            self.put(x + 2, y, '[', col);
            let e = self.text(x + 4, y, title, title_col);
            self.put(e, y, ' ', col);
            self.put(e + 1, y, ']', col);
            self.put(x + 3, y, ' ', col);
        }
    }
}

pub struct Gfx {
    pub cw: usize, pub ch: usize, pub w: usize, pub h: usize,
    dc: HDC, bits: *mut u32,
    atlas: HashMap<char, Box<[u8]>>,
    fb: Vec<u32>, glow: Vec<[f32; 3]>, tmp: Vec<[f32; 3]>, vignette: Vec<f32>,
    bmi: BITMAPINFO,
}

fn dib_info(w: i32, h: i32) -> BITMAPINFO {
    let mut b: BITMAPINFO = unsafe { std::mem::zeroed() };
    b.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    b.bmiHeader.biWidth = w; b.bmiHeader.biHeight = -h;
    b.bmiHeader.biPlanes = 1; b.bmiHeader.biBitCount = 32;
    b
}

pub unsafe fn make_font(px: i32) -> (HFONT, usize, usize) {
    let name: Vec<u16> = "Consolas\0".encode_utf16().collect();
    let font = CreateFontW(-px, 0, 0, 0, 500, 0, 0, 0, DEFAULT_CHARSET as u32, 0, 0,
                           ANTIALIASED_QUALITY as u32, FIXED_PITCH as u32, name.as_ptr());
    let dc = CreateCompatibleDC(std::ptr::null_mut());
    SelectObject(dc, font as _);
    let mut m: TEXTMETRICW = std::mem::zeroed();
    GetTextMetricsW(dc, &mut m);
    DeleteDC(dc);
    (font, m.tmAveCharWidth as usize, m.tmHeight as usize)
}

impl Gfx {
    pub unsafe fn new(font: HFONT, cw: usize, ch: usize, cols: usize, rows: usize) -> Self {
        let dc = CreateCompatibleDC(std::ptr::null_mut());
        let info = dib_info(cw as i32, ch as i32);
        let mut bits = std::ptr::null_mut();
        let bmp = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
        SelectObject(dc, bmp as _);
        SelectObject(dc, font as _);
        SetBkMode(dc, TRANSPARENT as _);
        SetTextColor(dc, 0x00FF_FFFF);
        let (w, h) = (cols * cw, rows * ch);
        let vignette = (0..cols * rows).map(|i| {
            let x = (i % cols) as f32 / cols as f32 - 0.5;
            let y = (i / cols) as f32 / rows as f32 - 0.5;
            1.0 - (x * x + y * y) * 0.55
        }).collect();
        Self {
            cw, ch, w, h, dc, bits: bits as *mut u32, atlas: HashMap::new(), fb: vec![0; w * h],
            glow: vec![[0.0; 3]; cols * rows], tmp: vec![[0.0; 3]; cols * rows], vignette,
            bmi: dib_info(w as i32, h as i32),
        }
    }

    fn glyph(&mut self, c: char) {
        if self.atlas.contains_key(&c) { return; }
        let n = self.cw * self.ch;
        unsafe {
            std::slice::from_raw_parts_mut(self.bits, n).fill(0);
            let mut u = [0u16; 2];
            let s = c.encode_utf16(&mut u);
            TextOutW(self.dc, 0, 0, s.as_ptr(), s.len() as i32);
            GdiFlush();
            let px = std::slice::from_raw_parts(self.bits, n);
            self.atlas.insert(c, px.iter().map(|p| (p & 0xFF) as u8).collect());
        }
    }

    fn bloom(&mut self, g: &Grid) {
        let (cols, rows) = (g.cols, g.rows);
        for (o, c) in self.glow.iter_mut().zip(&g.cells) {
            *o = if c.ch == ' ' { [0.0; 3] } else {
                let w = if matches!(c.ch, '.' | '\'' | '`' | ',') { 0.05 } else { 0.13 };
                [c.fg.0 as f32 * w, c.fg.1 as f32 * w, c.fg.2 as f32 * w]
            };
        }
        for y in 0..rows { for x in 0..cols {
            let mut s = [0.0; 3];
            for q in x.saturating_sub(3)..(x + 4).min(cols) {
                let v = self.glow[y * cols + q];
                for k in 0..3 { s[k] += v[k] / 7.0; }
            }
            self.tmp[y * cols + x] = s;
        }}
        for y in 0..rows { for x in 0..cols {
            let mut s = [0.0; 3];
            for r in y.saturating_sub(2)..(y + 3).min(rows) {
                let v = self.tmp[r * cols + x];
                for k in 0..3 { s[k] += v[k] / 5.0; }
            }
            self.glow[y * cols + x] = s;
        }}
    }

    pub fn render(&mut self, g: &Grid) {
        for i in 0..g.cells.len() { let c = g.cells[i].ch; self.glyph(c); }
        self.bloom(g);
        let (cw, ch, w) = (self.cw, self.ch, self.w);
        for y in 0..g.rows { for x in 0..g.cols {
            let i = y * g.cols + x;
            let c = g.cells[i];
            let v = self.vignette[i];
            let gl = self.glow[i];
            let bg = [(c.bg.2 as f32 + gl[2]) * v, (c.bg.1 as f32 + gl[1]) * v, (c.bg.0 as f32 + gl[0]) * v];
            let fg = [c.fg.2 as f32 * v, c.fg.1 as f32 * v, c.fg.0 as f32 * v];
            let solid = pack(bg);
            let cov = &self.atlas[&c.ch];
            for py in 0..ch {
                let row = &mut self.fb[(y * ch + py) * w + x * cw..][..cw];
                let glyph = &cov[py * cw..][..cw];
                for (d, &a) in row.iter_mut().zip(glyph) {
                    *d = if a == 0 { solid } else {
                        let t = a as f32 / 255.0;
                        pack([bg[0] + (fg[0] - bg[0]) * t, bg[1] + (fg[1] - bg[1]) * t, bg[2] + (fg[2] - bg[2]) * t])
                    };
                }
                if py % 3 == 2 {
                    row.iter_mut().for_each(|p| *p -= (*p >> 3) & 0x001F_1F1F);
                }
            }
        }}
    }

    pub unsafe fn present(&self, hwnd: HWND) {
        let dc = GetDC(hwnd);
        SetDIBitsToDevice(dc, 0, 0, self.w as u32, self.h as u32, 0, 0, 0, self.h as u32,
                          self.fb.as_ptr() as _, &self.bmi, DIB_RGB_COLORS);
        ReleaseDC(hwnd, dc);
    }
}

#[inline]
fn pack(c: [f32; 3]) -> u32 {
    (c[0].min(255.0) as u32) | (c[1].min(255.0) as u32) << 8 | (c[2].min(255.0) as u32) << 16
}
