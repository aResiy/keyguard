use crate::gfx::{mix, pal, Grid, Rgb};

const RAMP: &[u8] = b" .'`,:;_-~!i+<>il1|/\\(){}[]?rcvxnuzjtfXYUJCLQ0OZmwqpdbkhao*#MW&8%B@$";
const NOISE: &[u8] = b"{}[]<>/\\|!?#$%&*+=~:;01ABCDEFXYZ";
pub const INTRO_END: f32 = 5.6;

pub fn hash(x: usize, y: usize, s: u32) -> u32 {
    let mut h = (x as u32).wrapping_mul(73856093) ^ (y as u32).wrapping_mul(19349663) ^ s.wrapping_mul(83492791);
    h ^= h >> 13;
    h = h.wrapping_mul(0x5bd1e995);
    h ^ (h >> 15)
}

pub fn scramble(x: usize, y: usize, s: u32) -> char {
    NOISE[hash(x, y, s) as usize % NOISE.len()] as char
}

fn smooth(a: f32, b: f32, x: f32) -> f32 {
    let t = ((x - a) / (b - a)).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

pub fn eye_pixel(u: f32, v: f32, t: f32, open: f32, pupil: f32, iris: Rgb, hot: Rgb) -> (f32, Rgb) {
    let lid = open * 0.60 * (1.0 - u * u).max(0.0).powf(0.85);
    let inside = if lid <= 0.0 { 0.0 } else { 1.0 - smooth(lid - 0.05, lid, v.abs()) };
    if inside <= 0.0 {
        let edge = (1.0 - (v.abs() - lid).abs() * 9.0).max(0.0) * (u.abs() < 1.0) as u8 as f32;
        return (0.05 + edge * 0.34, mix(pal::TEAL_D, pal::RUST, edge));
    }
    let r = (u * u + v * v).sqrt();
    let a = v.atan2(u);
    let glint = (-((u + 0.15).powi(2) + (v + 0.15).powi(2)) * 420.0).exp();
    let (l, c) = if r < pupil {
        (0.015, pal::VOID)
    } else if r < 0.47 {
        let k = (r - pupil) / (0.47 - pupil);
        let fibre = 0.5 + 0.5 * (a * 27.0 + (a * 7.0 + t * 0.7).sin() * 1.7 + r * 11.0).sin();
        let ring = 1.0 - smooth(0.82, 1.0, k) * 0.75;
        (((0.5 + 0.5 * fibre) * (1.0 - k * 0.25) * ring).powf(0.75), mix(hot, iris, k * 1.25))
    } else {
        let vein = 0.5 + 0.5 * (a * 41.0 + r * 19.0).sin();
        (0.13 + 0.15 * (1.0 - u.abs()) + vein * 0.05, mix(pal::TEAL_D, pal::TEAL, 0.25 * (1.0 - u.abs())))
    };
    let l = l * inside + 0.05 * (1.0 - inside);
    if glint > 0.3 && inside > 0.5 { (1.0, pal::SAND) } else { (l, c) }
}

pub fn ramp_char(l: f32, x: usize, y: usize, s: u32) -> char {
    let n = RAMP.len() as f32 - 1.0;
    let i = (l.clamp(0.0, 1.0) * n) as usize;
    let j = (i + (hash(x, y, s) % 3) as usize).min(RAMP.len() - 1);
    RAMP[if i == 0 { 0 } else { j }] as char
}

const LOGO: [[&str; 5]; 8] = [
    [r" _  __ ", r"| |/ / ", r"| ' /  ", r"| . \  ", r"|_|\_\ "],
    [r" _____ ", r"| ____|", r"|  _|  ", r"| |___ ", r"|_____|"],
    [r"__   __", r"\ \ / /", r" \ V / ", r"  | |  ", r"  |_|  "],
    [r"  ____ ", r" / ___|", r"| |  _ ", r"| |_| |", r" \____|"],
    [r" _   _ ", r"| | | |", r"| | | |", r"| |_| |", r" \___/ "],
    [r"    _    ", r"   / \   ", r"  / _ \  ", r" / ___ \ ", r"/_/   \_\"],
    [r" ____  ", r"|  _ \ ", r"| |_) |", r"|  _ < ", r"|_| \_\"],
    [r" ____  ", r"|  _ \ ", r"| | | |", r"| |_| |", r"|____/ "],
];

pub fn logo_lines() -> [String; 5] {
    std::array::from_fn(|r| LOGO.iter().map(|l| l[r]).collect::<Vec<_>>().join(" "))
}

pub fn draw_logo(g: &mut Grid, x0: usize, y0: usize, progress: f32, t: f32) {
    let lines = logo_lines();
    let w = lines[0].chars().count() as f32;
    let s = (t * 24.0) as u32;
    for (r, line) in lines.iter().enumerate() {
        for (q, ch) in line.chars().enumerate() {
            if ch == ' ' { continue; }
            let p = q as f32 / w;
            let front = progress * 1.25;
            if p > front { continue; }
            let (x, y) = (x0 + q, y0 + r);
            if front - p < 0.2 && progress < 1.0 {
                g.put(x, y, scramble(x, y, s), pal::TEAL);
            } else {
                let shine = ((p * 8.0 - t * 1.4).sin() * 0.5 + 0.5).powi(6);
                g.put(x, y, ch, mix(mix(pal::ORANGE, pal::AMBER, r as f32 / 4.0), pal::SAND, shine));
            }
        }
    }
}

fn boot_lines(hook_ok: bool) -> [&'static str; 4] {
    [
        if hook_ok { "> ПЕРЕВІРКА WH_KEYBOARD_LL ........... ДОСТУПНИЙ" }
        else { "> ПЕРЕВІРКА WH_KEYBOARD_LL ........... ПОМИЛКА" },
        "> КЛЮЧ СЕАНСУ 256 БІТ ................ СТВОРЕНО",
        "> ОБ'ЄКТ ЗАХИСТУ ..................... КЛАВІАТУРНЕ ВВЕДЕННЯ",
        "> ЗАХИСТ ОЧІКУЄ ЗАПУСКУ: F2",
    ]
}

pub fn draw_intro(g: &mut Grid, t: f32, hook_ok: bool) {
    let (cols, rows) = (g.cols, g.rows);
    let (cx, cy) = (cols as f32 / 2.0, rows as f32 * 0.33);
    let scale = cols as f32 * 0.43;
    let fade = smooth(0.0, 0.7, t);
    let open = smooth(0.7, 2.0, t) * (1.0 - 0.1 * ((t - 2.6).max(0.0) * 1.8).sin().abs());
    let pupil = 0.2 - 0.09 * smooth(2.0, 2.7, t) + 0.015 * (t * 5.0).sin();
    let sweep = (t - 2.05) * 62.0;
    let reveal = smooth(4.75, INTRO_END, t).powi(2) * cols as f32 * 0.72;
    let s = (t * 14.0) as u32;
    for y in 0..rows { for x in 0..cols {
        let (dx, dy) = (x as f32 - cx, (y as f32 - cy) * 2.05);
        let dist = (dx * dx + dy * dy).sqrt();
        if reveal > 0.0 && dist < reveal { continue; }
        let (u, v) = (dx / scale, dy / scale);
        let (mut l, mut col) = eye_pixel(u, v, t, open.max(0.015), pupil, pal::ORANGE, pal::SAND);
        let haze = 0.5 + 0.5 * ((x as f32 * 0.09 + t * 0.8).sin() * (y as f32 * 0.21 - t * 0.5).cos());
        if l < 0.09 { l += haze * 0.07; col = mix(pal::TEAL_D, pal::RUST, y as f32 / rows as f32); }
        let scan = (-(x as f32 - sweep).powi(2) / 7.0).exp();
        let c = &mut g.cells[y * cols + x];
        c.bg = pal::VOID;
        c.ch = if t < 0.7 && (hash(x, y, s) as f32 / u32::MAX as f32) < 0.5 * fade { scramble(x, y, s) }
               else if scan > 0.4 && t < 3.8 { scramble(x, y, s) }
               else { ramp_char(l, x, y, s / 3) };
        c.fg = if scan > 0.08 && t < 3.8 { mix(col, pal::TEAL, scan) } else { mix(pal::VOID, col, fade * (0.3 + l * 1.1)) };
        if reveal > 0.0 && dist < reveal + 2.5 { c.ch = scramble(x, y, s); c.fg = pal::TEAL; }
    }}
    if t > 2.9 && reveal < cols as f32 * 0.3 {
        let w = logo_lines()[0].chars().count();
        let (lx, ly) = ((cols - w) / 2, rows - 13);
        g.fill(lx.saturating_sub(2), ly - 1, w + 4, 12, pal::VOID);
        draw_logo(g, lx, ly, ((t - 2.9) / 0.8).min(1.0), t);
        for (i, line) in boot_lines(hook_ok).iter().enumerate() {
            let shown = (((t - 3.3 - i as f32 * 0.22) * 90.0).max(0.0) as usize).min(line.chars().count());
            let text: String = line.chars().take(shown).collect();
            g.text(lx, ly + 6 + i, &text, if i == 3 { pal::TEAL } else { pal::MUTED });
        }
    }
}

pub fn draw_backdrop(g: &mut Grid, t: f32) {
    let (cols, rows) = (g.cols, g.rows);
    let tick = (t * 1.5) as u32;
    for y in 0..rows { for x in 0..cols {
        let c = &mut g.cells[y * cols + x];
        if c.ch != ' ' { continue; }
        let depth = if c.bg == pal::VOID { 1.0 } else { 0.62 };
        let above = (rows - y) as f32;

        let lane = x + y / 3;
        let seed = hash(lane, 3, 11);
        let speed = 9.0 + (seed % 9) as f32;
        let drop = (y as f32 - t * speed + (seed % 97) as f32).rem_euclid(rows as f32 + 12.0);
        if drop < 2.0 && seed % 4 == 0 {
            c.ch = '/';
            c.fg = mix(c.bg, pal::TEAL, 0.20 * depth);
            continue;
        }

        let near = x / 11;
        let far = (x + 5) / 6;
        let near_h = rows as f32 * (0.14 + 0.30 * (hash(near, 1, 5) % 100) as f32 / 100.0);
        let far_h = rows as f32 * (0.30 + 0.42 * (hash(far, 2, 9) % 100) as f32 / 100.0);
        if above < near_h {
            let lit = x % 3 != 0 && y % 2 == 0 && hash(x, y, 21) % 4 == 0;
            let flicker = hash(x, y, tick / 3) % 23 != 0;
            if lit && flicker {
                let warm = hash(x, y, 2) % 5 != 0;
                c.ch = if hash(x, y, 8) % 2 == 0 { ':' } else { '=' };
                c.fg = mix(c.bg, if warm { pal::AMBER } else { pal::TEAL }, 0.34 * depth);
            } else {
                c.ch = '.';
                c.fg = mix(c.bg, pal::RUST, 0.20 * depth);
            }
            continue;
        }
        if above < far_h {
            if x % 2 == 0 && y % 2 == 1 && hash(x, y, 31) % 7 == 0 {
                c.ch = '.';
                c.fg = mix(c.bg, pal::ORANGE, 0.20 * depth);
            }
            continue;
        }

        let wave = (x as f32 * 0.07 + t * 0.22).sin() + (y as f32 * 0.31 - t * 0.13 + x as f32 * 0.02).cos();
        if wave > 1.05 && (x + y) % 3 == 0 {
            c.ch = if wave > 1.5 { '~' } else { '-' };
            let tone = mix(pal::TEAL_D, pal::RUST, above / rows as f32 * -1.0 + 1.0);
            c.fg = mix(c.bg, tone, 0.34 * depth);
        }
    }}
}
