use crate::crypto::{strength, SecureBuffer, MAX_CHARS};
use crate::eye::{draw_backdrop, draw_intro, draw_logo, eye_pixel, ramp_char, scramble, INTRO_END};
use crate::gfx::{mix, pal, Grid, Rgb};
use crate::guard::{self, Event, Guard, Spy, AUTO_PROBES, HOOK_MARGIN_MS, LATENCY_LIMIT_MS, SCAN_PROBES};
use std::time::Instant;
use zeroize::Zeroizing;
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::UI::Controls::Dialogs::*;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::WindowsAndMessaging::{FlashWindowEx, SetWindowTextW, FLASHWINFO, FLASHW_ALL, FLASHW_STOP, FLASHW_TIMERNOFG};

#[derive(Clone, Copy, PartialEq)]
pub enum Action { Help, Power, Protect, Shield, Show, Clear, Scan, Report, Spy, Key(char), Back, VkShift, VkLang, Close }

struct Hit { x: usize, y: usize, w: usize, h: usize, action: Action }
struct LogLine { time: String, text: String, col: Rgb, born: f32 }
#[derive(Clone, Copy, PartialEq)]
enum Verdict { Clean, Hook, Slow }

fn classify(total: f32, downstream: f32, hook_limit: f32) -> Verdict {
    if total >= LATENCY_LIMIT_MS { Verdict::Slow }
    else if downstream >= hook_limit { Verdict::Hook }
    else { Verdict::Clean }
}

const AUTO_PERIOD_S: f32 = 3.0;
const PACKET_LIFE_S: f32 = 0.8;

struct Packet { ch: char, born: f32, blocked: bool }

fn demo_step(stolen: u64, protected: bool, blocked: u64) -> usize {
    match (protected, stolen > 0, blocked > 0) {
        (false, false, _) => 0,
        (false, true, _) => 1,
        (true, _, false) => 2,
        (true, _, true) => 3,
    }
}

fn tail(text: &[char], width: usize) -> Zeroizing<String> {
    Zeroizing::new(text[text.len().saturating_sub(width)..].iter().collect())
}

struct Alert { title: &'static str, lines: Vec<String>, col: Rgb }

const EN: [&str; 4] = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm"];
const UA: [&str; 4] = ["1234567890", "йцукенгшщзхї", "фівапролджє", "ячсмитьбю"];
const DIGITS: [[&str; 5]; 10] = [
    ["###", "# #", "# #", "# #", "###"], [" # ", "## ", " # ", " # ", "###"],
    ["###", "  #", "###", "#  ", "###"], ["###", "  #", "###", "  #", "###"],
    ["# #", "# #", "###", "  #", "  #"], ["###", "#  ", "###", "  #", "###"],
    ["###", "#  ", "###", "# #", "###"], ["###", "  #", " # ", " # ", " # "],
    ["###", "# #", "###", "# #", "###"], ["###", "# #", "###", "  #", "###"],
];
const STRENGTH: [(&str, Rgb); 5] = [("дуже слабкий", pal::PINK), ("слабкий", pal::ORANGE),
    ("середній", pal::AMBER), ("надійний", pal::SAND), ("дуже надійний", pal::TEAL)];

fn clock() -> String {
    let t = unsafe { let mut s = std::mem::zeroed(); GetLocalTime(&mut s); s };
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}

pub struct App {
    start: Instant,
    guard: Option<Guard>,
    buffer: SecureBuffer,
    show: bool,
    vk_shift: bool,
    vk_ua: bool,
    log: Vec<LogLine>,
    alert: Option<Alert>,
    help: bool,
    latency: Option<f32>,
    medians: Vec<f32>,
    verdict: Verdict,
    baseline: Option<f32>,
    hook_limit: f32,
    hook_ok: bool,
    pending: Option<Verdict>,
    history: Vec<f32>,
    next_check: f32,
    auto_busy: bool,
    spy: Option<Spy>,
    packets: Vec<Packet>,
    spy_seen: u64,
    stolen_open: u64,
    stolen_protected: u64,
    demo_blocked: u64,
    scanning: Option<usize>,
    mouse: (usize, usize),
    hits: Vec<Hit>,
    intro_skip: Option<f32>,
    pub hwnd: isize,
}

impl App {
    pub fn new() -> Self {
        let mut a = Self {
            start: Instant::now(), guard: None, buffer: SecureBuffer::new(), show: false,
            vk_shift: false, vk_ua: true, log: vec![], alert: None, help: false, latency: None,
            medians: vec![], verdict: Verdict::Clean, baseline: None, hook_limit: f32::MAX, hook_ok: guard::preflight(), pending: None, history: vec![], next_check: 0.0, auto_busy: false, spy: None, packets: vec![], spy_seen: 0, stolen_open: 0, stolen_protected: 0, demo_blocked: 0, scanning: None, mouse: (0, 0), hits: vec![],
            intro_skip: None, hwnd: 0,
        };
        if a.hook_ok { a.note("Готово. Натисніть F2, щоб запустити захист.", pal::MUTED); }
        else { a.note("[!] Система не дозволяє встановити хук.", pal::PINK); }
        a
    }

    fn t(&self) -> f32 { self.start.elapsed().as_secs_f32() }

    fn intro_time(&self) -> f32 {
        match self.intro_skip { Some(off) => self.t() + off, None => self.t() }
    }
    fn in_intro(&self) -> bool { self.intro_time() < INTRO_END }

    fn note(&mut self, text: &str, col: Rgb) {
        let born = self.t();
        self.log.push(LogLine { time: clock(), text: text.into(), col, born });
    }

    fn popup(&mut self, title: &'static str, lines: &[&str], col: Rgb) {
        self.alert = Some(Alert { title, lines: lines.iter().map(|s| s.to_string()).collect(), col });
    }

    fn power(&mut self) {
        if self.guard.is_some() {
            self.spy = None;
            self.guard = None;
            drop(guard::drain());
            self.buffer = SecureBuffer::new();
            self.show = false;
            self.packets.clear();
            self.alarm(false);
            self.scanning = None;
            self.auto_busy = false;
            self.pending = None;
            self.baseline = None;
            self.verdict = Verdict::Clean;
            self.note("[-] Хук знято, захист вимкнено.", pal::MUTED);
            return;
        }
        match Guard::start() {
            Ok(g) => { self.guard = Some(g); self.next_check = self.t() + 0.2; self.note("[+] Хук WH_KEYBOARD_LL встановлено.", pal::AMBER); }
            Err(e) => {
                self.note(&format!("[!] {e}"), pal::PINK);
                self.popup("ПОМИЛКА", &["Не вдалося встановити клавіатурний хук.", "Перезапустіть програму."], pal::PINK);
            }
        }
    }

    fn need_guard(&mut self) -> bool {
        if self.guard.is_none() {
            self.popup("УВАГА", &["Спочатку запустіть захист (F2)."], pal::AMBER);
        }
        self.guard.is_some()
    }

    fn protect(&mut self) {
        if !self.need_guard() { return; }
        let on = !guard::is_protected();
        guard::set_protected(on);
        if on { self.note("Захищений режим УВІМКНЕНО.", pal::TEAL) }
        else { self.note("Захищений режим вимкнено.", pal::MUTED) }
    }

    fn shield(&mut self) {
        if !self.need_guard() { return; }
        let on = !guard::is_shield();
        guard::set_shield(on);
        if on { self.note("Щит УВІМКНЕНО для сумісних полів. Перевірте введення тестовим текстом.", pal::TEAL) }
        else { self.note("Щит вимкнено.", pal::MUTED) }
    }

    fn alarm(&self, on: bool) {
        let title: Vec<u16> = (if on { "KeyGuard - УВАГА: незвична затримка введення" } else { "KeyGuard" })
            .encode_utf16().chain([0]).collect();
        unsafe {
            SetWindowTextW(self.hwnd as _, title.as_ptr());
            let f = FLASHWINFO { cbSize: std::mem::size_of::<FLASHWINFO>() as u32, hwnd: self.hwnd as _,
                dwFlags: if on { FLASHW_ALL | FLASHW_TIMERNOFG } else { FLASHW_STOP }, uCount: 0, dwTimeout: 0 };
            FlashWindowEx(&f);
        }
    }

    fn scan(&mut self) {
        if !self.need_guard() || self.scanning.is_some() { return; }
        if self.spy.is_some() {
            self.popup("УВАГА", &["Вийдіть із демо (F7): навчальний хук", "теж рахується як сторонній."], pal::AMBER);
            return;
        }
        self.scanning = Some(0);
        self.note(&format!("Сканування ланцюжка хуків: {SCAN_PROBES} зондів..."), pal::MUTED);
        guard::scan(SCAN_PROBES, false);
    }

    fn toggle_spy(&mut self) {
        if !self.need_guard() { return; }
        if self.spy.take().is_some() {
            self.packets.clear();
            self.note("Демо закрито, дані шпигуна стерто.", pal::MUTED);
            return;
        }
        let started = Spy::start(self.guard.as_ref().unwrap());
        match started {
            Ok(spy) => {
                self.spy = Some(spy);
                self.packets.clear();
                self.spy_seen = 0;
                self.stolen_open = 0;
                self.stolen_protected = 0;
                self.demo_blocked = 0;
                self.note("Демо: навчальний шпигун бачить лише це вікно.", pal::PINK);
            }
            Err(e) => self.note(&format!("[!] {e}"), pal::PINK),
        }
    }

    fn apply_verdict(&mut self, v: Verdict, median: f32) {
        self.verdict = v;
        self.alarm(v != Verdict::Clean);
        match v {
            Verdict::Slow => self.note(&format!("[!] Велика затримка: {median:.2} мс, можливий кейлогер."), pal::PINK),
            Verdict::Hook => self.note("[!] Можливий новий хук (кейлогер або звичайна програма).", pal::ORANGE),
            Verdict::Clean => self.note("Пороги затримки не перевищено.", pal::TEAL),
        }
    }

    // Ручну перевірку і фонові вимірювання обробляємо окремо.
    fn scan_done(&mut self, median: f32, downstream: f32, spread: f32, min: f32, max: f32, auto: bool) {
        if self.guard.is_none() { return; }
        self.history.push(median);
        if self.history.len() > 400 { self.history.drain(..200); }
        self.latency = Some(median);

        if self.baseline.is_none() {
            self.baseline = Some(downstream);
            self.hook_limit = downstream + HOOK_MARGIN_MS.max(spread);
            self.note(&format!("Норма ланцюжка: {downstream:.3} мс, поріг нового хука: {:.3} мс.", self.hook_limit), pal::MUTED);
            if downstream >= 0.05 {
                self.note("Ймовірно, у системі вже є хуки інших програм: стежимо за новими.", pal::AMBER);
            }
        }
        let v = classify(median, downstream, self.hook_limit);
        if auto {
            self.auto_busy = false;
            if self.spy.is_some() { return; }

            if v == self.verdict { self.pending = None; }
            else if self.pending == Some(v) { self.pending = None; self.apply_verdict(v, median); }
            else { self.pending = Some(v); }
            return;
        }
        self.scanning = None;
        self.pending = None;
        self.medians.push(median);
        self.note(&format!("Затримка: {median:.3} мс (мін {min:.3}, макс {max:.3}), далі ланцюжком {downstream:.3} мс"), pal::TEXT);
        self.apply_verdict(v, median);
        match v {
            Verdict::Slow => {
                let l1 = format!("Затримка {median:.2} мс досягла порога ({LATENCY_LIMIT_MS} мс).");
                self.popup("ПІДОЗРА НА КЕЙЛОГЕР", &[&l1, "Можлива причина - повільний хук.", "Перевірте систему антивірусом."], pal::PINK);
            }
            Verdict::Hook => self.popup("МОЖЛИВИЙ НОВИЙ ХУК", &["Змінилася затримка в ланцюжку.", "Це може бути кейлогер, а може звичайна", "програма (оверлей, гарячі клавіші)."], pal::ORANGE),
            Verdict::Clean => {}
        }
    }

    fn report(&mut self) {
        let name = clock().replace(':', "");
        let mut file: Vec<u16> = format!("keyguard_report_{name}.txt").encode_utf16().collect();
        file.resize(1024, 0);
        let filter: Vec<u16> = "Текстовий файл\0*.txt\0\0".encode_utf16().collect();
        let ext: Vec<u16> = "txt\0".encode_utf16().collect();
        let mut o: OPENFILENAMEW = unsafe { std::mem::zeroed() };
        o.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        o.hwndOwner = self.hwnd as _;
        o.lpstrFilter = filter.as_ptr();
        o.lpstrFile = file.as_mut_ptr();
        o.nMaxFile = 1024;
        o.lpstrDefExt = ext.as_ptr();
        o.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
        if unsafe { GetSaveFileNameW(&mut o) } == 0 { return; }
        let end = file.iter().position(|&c| c == 0).unwrap_or(file.len());
        let path = String::from_utf16_lossy(&file[..end]);
        let avg = if self.medians.is_empty() { 0.0 } else { self.medians.iter().sum::<f32>() / self.medians.len() as f32 };
        let mut s = format!("Звіт про сеанс роботи KeyGuard\n{}\nТривалість сеансу: {:.0} с\n\n\
            Приховано натискань   : {}\nЗахищено щитом        : {}\nОброблено натискань   : {}\nСканувань             : {}\n\
            Середня затримка      : {avg:.3} мс\nПоріг попередження    : {LATENCY_LIMIT_MS} мс\n\nЖурнал подій:\n",
            "=".repeat(42), self.t(), guard::blocked(), guard::shielded(), guard::total(), self.medians.len());
        for l in &self.log { s += &format!("[{}] {}\n", l.time, l.text); }
        match std::fs::write(&path, s) {
            Ok(()) => { self.note(&format!("Звіт збережено: {path}"), pal::TEAL);
                        self.popup("ГОТОВО", &["Звіт успішно збережено."], pal::TEAL); }
            Err(e) => { self.note(&format!("[!] Помилка збереження: {e}"), pal::PINK);
                        self.popup("ПОМИЛКА", &["Не вдалося зберегти звіт.", "Оберіть іншу папку."], pal::PINK); }
        }
    }

    fn run(&mut self, a: Action) {
        match a {
            Action::Help => self.help = true,
            Action::Power => self.power(),
            Action::Protect => self.protect(),
            Action::Shield => self.shield(),
            Action::Show => self.show = !self.show,
            Action::Clear => self.buffer.clear(),
            Action::Scan => self.scan(),
            Action::Report => self.report(),
            Action::Spy => self.toggle_spy(),
            Action::Key(c) => {
                let c = if self.vk_shift { c.to_uppercase().next().unwrap_or(c) } else { c };
                self.buffer.push(c);
                self.vk_shift = false;
            }
            Action::Back => self.buffer.backspace(),
            Action::VkShift => self.vk_shift = !self.vk_shift,
            Action::VkLang => self.vk_ua = !self.vk_ua,
            Action::Close => { self.alert = None; self.help = false; }
        }
    }

    fn skip_intro(&mut self) -> bool {
        if !self.in_intro() { return false; }
        if self.intro_time() < 4.75 { self.intro_skip = Some(4.75 - self.t()); }
        true
    }

    pub fn on_key(&mut self, vk: u16) {
        if self.skip_intro() { return; }
        if self.alert.is_some() || self.help {
            if vk == VK_ESCAPE || vk == VK_RETURN { self.run(Action::Close); }
            return;
        }
        match vk {
            VK_F1 => self.run(Action::Help), VK_F2 => self.run(Action::Power),
            VK_F3 => self.run(Action::Protect), VK_F4 => self.run(Action::Show),
            VK_F5 => self.run(Action::Scan), VK_F6 => self.run(Action::Clear),
            VK_F7 => self.run(Action::Spy), VK_F8 => self.run(Action::Shield),
            VK_F9 => self.run(Action::Report), _ => {}
        }
    }

    pub fn on_mouse(&mut self, cell: (usize, usize)) { self.mouse = cell; }

    pub fn on_click(&mut self) {
        if self.skip_intro() { return; }
        let (x, y) = self.mouse;
        let hit = self.hits.iter().find(|h| x >= h.x && x < h.x + h.w && y >= h.y && y < h.y + h.h).map(|h| h.action);
        if let Some(a) = hit { self.run(a); }
    }

    fn sync_demo(&mut self, t: f32) {
        if self.spy.is_none() { return; }
        let seen = guard::spy_events();
        let fresh = seen.saturating_sub(self.spy_seen) as usize;
        if fresh > 0 {
            let text = guard::spy_text();
            for (i, &ch) in text[text.len().saturating_sub(fresh)..].iter().enumerate() {
                self.packets.push(Packet { ch, born: t + i as f32 * 0.07, blocked: false });
            }
            if guard::is_protected() { self.stolen_protected += fresh as u64; }
            else { self.stolen_open += fresh as u64; }
            self.spy_seen = seen;
        }
        self.packets.retain(|p| t - p.born < PACKET_LIFE_S);
    }

    fn pump_guard(&mut self) {
        for e in guard::drain() {
            match e {
                Event::Char(c) => if self.guard.is_some() && self.alert.is_none() && !self.help && !self.in_intro() && self.buffer.push(c)
                    && self.spy.is_some() {
                    self.demo_blocked += 1;
                    let born = self.t();
                    self.packets.push(Packet { ch: '*', born, blocked: true });
                },
                Event::Back => if self.guard.is_some() && self.alert.is_none() && !self.help { self.buffer.backspace(); },
                Event::Key(vk) => self.on_key(vk),
                Event::ScanProgress(n) => if self.scanning.is_some() { self.scanning = Some(n); },
                Event::ScanDone { median, downstream, spread, min, max, auto } => self.scan_done(median, downstream, spread, min, max, auto),
                Event::ShieldFailed => {
                    self.note("[!] Щит: символ заблоковано, повідомлення не надіслано.", pal::PINK);
                    self.popup("ПОМИЛКА ЩИТА", &["Не вдалося надіслати символ.", "Перевірте введений текст."], pal::PINK);
                }
                Event::ScanFailed { auto: true } => {
                    self.auto_busy = false;
                    self.pending = None;
                    if self.guard.is_some() {
                        self.note("[!] Автоперевірку перервано: немає результату.", pal::AMBER);
                    }
                }
                Event::ScanFailed { auto: false } => {
                    self.scanning = None;
                    self.pending = None;
                    if self.guard.is_some() { self.note("[!] Сканування перервано: хук не отримав зонд.", pal::PINK); }
                }
            }
        }
    }

    fn button(&mut self, g: &mut Grid, x: usize, y: usize, label: &str, a: Action, col: Rgb, on: bool) -> usize {
        let w = label.chars().count() + 4;
        let hover = self.mouse.0 >= x && self.mouse.0 < x + w && self.mouse.1 >= y && self.mouse.1 < y + 3;
        let line = if !on { pal::LINE } else if hover { pal::SAND } else { col };
        g.frame(x, y, w, 3, line, "", line);
        if hover && on { g.fill(x + 1, y + 1, w - 2, 1, mix(pal::PANEL, col, 0.28)); }
        g.text(x + 2, y + 1, label, if on { if hover { pal::SAND } else { col } } else { pal::MUTED });
        self.hits.push(Hit { x, y, w, h: 3, action: a });
        x + w + 1
    }

    fn state_color(&self) -> Rgb {
        if self.verdict == Verdict::Slow { pal::PINK } else if self.verdict == Verdict::Hook { pal::ORANGE }
        else if guard::is_protected() { pal::TEAL }
        else if self.guard.is_some() { pal::AMBER } else { pal::RUST }
    }

    fn header(&self, g: &mut Grid, t: f32) {
        let col = self.state_color();
        g.frame(1, 0, 17, 9, pal::LINE, "", col);
        let blink = ((t * 0.55).sin().powi(40) * 1.0).min(1.0);
        let open = if self.guard.is_some() { 0.98 - blink * 0.9 } else { 0.22 };
        let look = (t * 0.4).sin() * 0.05;
        for y in 1..8 { for x in 2..17 {
            let (u, v) = ((x as f32 - 9.0) / 7.6 - look, (y as f32 - 4.0) * 1.15 / 4.6);
            let (l, c) = eye_pixel(u, v, t, open, 0.17, col, mix(col, pal::SAND, 0.6));
            let ch = ramp_char(if l < 0.09 { 0.0 } else { l }, x, y, (t * 4.0) as u32);
            g.put(x, y, ch, mix(pal::PANEL, c, 0.35 + l));
        }}
        draw_logo(g, 20, 1, 1.0, t);
        g.text(20, 7, "захист клавіатурного введення // хук WH_KEYBOARD_LL", pal::MUTED);
        let (status, sub) = if self.verdict == Verdict::Slow { ("ТРИВОГА", "важкий хук") }
            else if self.verdict == Verdict::Hook { ("УВАГА", "є чужий хук") }
            else if guard::is_protected() { ("ЗАХИЩЕНО", "ввід ізольовано") }
            else if self.guard.is_some() { ("АКТИВНО", "хук встановлено") }
            else { ("ВИМКНЕНО", "хук не активний") };
        g.frame(86, 1, 17, 5, col, "СТАН", pal::MUTED);
        let pulse = 0.72 + 0.28 * (t * 3.2).sin();
        g.text(88, 2, if pulse > 0.75 { "(*)" } else { "( )" }, col);
        g.text(92, 2, status, mix(pal::PANEL, col, pulse));
        g.text(88, 4, sub, pal::MUTED);
    }

    fn big_number(g: &mut Grid, x: usize, y: usize, text: &str, col: Rgb) {
        let mut q = x;
        for ch in text.chars() {
            if let Some(d) = ch.to_digit(10) {
                for (r, row) in DIGITS[d as usize].iter().enumerate() {
                    for (i, c) in row.chars().enumerate() {
                        if c == '#' { g.put(q + i, y + r, '#', mix(col, pal::SAND, r as f32 / 9.0)); }
                    }
                }
                q += 4;
            } else {
                if ch == '.' { g.put(q, y + 4, '#', col); q += 2; }
                else { for r in 0..5 { if r == 2 { g.text(q, y + r, "--", col); } } q += 3; }
            }
        }
    }

    fn stats(&self, g: &mut Grid) {
        let cards: [(&str, String, &str, Rgb); 3] = [
            ("ПРИХОВАНО", format!("{:04}", (guard::blocked() + guard::shielded()) % 10000), "натискань", pal::TEAL),
            ("ОБРОБЛЕНО", format!("{:04}", guard::total() % 10000), "натискань", pal::AMBER),
            ("ЗАТРИМКА", self.latency.map_or("--".into(), |l| {
                if l >= 100.0 { format!("{l:.0}") } else if l >= 10.0 { format!("{l:.1}") } else { format!("{l:.2}") }
            }), "мс (медіана)", if self.verdict == Verdict::Slow { pal::PINK } else { pal::ORANGE }),
        ];
        for (i, (title, val, unit, col)) in cards.iter().enumerate() {
            let x = 1 + i * 34;
            let w = if i == 2 { 34 } else { 33 };
            g.frame(x, 12, w, 8, if i == 2 && self.verdict == Verdict::Slow { pal::PINK } else { pal::LINE }, title, *col);
            Self::big_number(g, x + 3, 13, val, *col);
            g.text(x + 21, 17, unit, pal::MUTED);
        }
    }

    fn input_panel(&mut self, g: &mut Grid, t: f32) {
        let prot = guard::is_protected();
        let col = if prot { pal::TEAL } else { pal::LINE };
        g.frame(1, 20, 102, 8, col, "ЗАХИЩЕНЕ ПОЛЕ", if prot { pal::TEAL } else { pal::AMBER });
        let plain = self.buffer.reveal();
        let mask = "*".repeat(self.buffer.len());
        let shown = if self.show { plain.as_str() } else { &mask };
        let e = g.text(5, 21, "> ", pal::AMBER);
        let e = g.text(e, 21, shown, pal::SAND);
        if (t * 2.0) as u32 % 2 == 0 { g.put(e, 21, '_', if prot { pal::TEAL } else { pal::MUTED }); }
        g.text(92, 21, &format!("{:>2}/{MAX_CHARS}", self.buffer.len()), pal::MUTED);

        let score = strength(&plain);
        let cells = if self.buffer.len() == 0 { 0 } else { (score * 40 + 36) / 4 }.min(40);
        let (label, scol) = if self.buffer.len() == 0 { ("порожньо", pal::MUTED) } else { STRENGTH[score] };
        g.text(5, 23, "СТІЙКІСТЬ [", pal::MUTED);
        for i in 0..40 {
            let c = if i < cells { mix(pal::ORANGE, scol, i as f32 / 40.0) } else { pal::LINE };
            g.put(16 + i, 23, if i < cells { '#' } else { '.' }, c);
        }
        g.text(56, 23, "]", pal::MUTED);
        g.text(58, 23, label, scol);

        let hex = self.buffer.cipher_hex(30);
        g.text(5, 24, "ШИФРОТЕКСТ ", pal::MUTED);
        g.text(16, 24, if hex.is_empty() { "(порожньо)" } else { &hex }, pal::TEAL_D);
        g.text(5, 26, if prot { "[x] Захищений режим: події приховано від наступних хуків" }
                      else { "[ ] Захищений режим вимкнено (F3)" }, if prot { pal::TEAL } else { pal::MUTED });
    }

    fn vkeyboard(&mut self, g: &mut Grid) {
        g.frame(1, 28, 66, 10, pal::LINE, "ВІРТУАЛЬНА КЛАВІАТУРА // МИША", pal::AMBER);
        let rows = if self.vk_ua { UA } else { EN };
        for (r, line) in rows.iter().enumerate() {
            let n = line.chars().count();
            let x0 = 3 + (48 - n * 4) / 2;
            for (i, ch) in line.chars().enumerate() {
                let c = if self.vk_shift { ch.to_uppercase().next().unwrap_or(ch) } else { ch };
                let (x, y) = (x0 + i * 4, 30 + r);
                let hover = self.mouse == (x, y) || self.mouse == (x + 1, y) || self.mouse == (x + 2, y);
                if hover { g.fill(x, y, 3, 1, mix(pal::PANEL, pal::AMBER, 0.35)); }
                g.put(x, y, '[', pal::LINE); g.put(x + 2, y, ']', pal::LINE);
                g.put(x + 1, y, c, if hover { pal::SAND } else { pal::TEXT });
                self.hits.push(Hit { x, y, w: 3, h: 1, action: Action::Key(ch) });
            }
        }
        let side: [(&str, Action, bool); 4] = [
            ("[ SHIFT  ]", Action::VkShift, self.vk_shift),
            (if self.vk_ua { "[ УКР>EN ]" } else { "[ EN>УКР ]" }, Action::VkLang, false),
            ("[ ПРОБІЛ ]", Action::Key(' '), false),
            ("[ СТЕРТИ ]", Action::Back, false)];
        for (i, (label, action, lit)) in side.iter().enumerate() {
            let (x, y) = (54, 30 + i);
            let hover = self.mouse.1 == y && self.mouse.0 >= x && self.mouse.0 < x + 10;
            if hover { g.fill(x, y, 10, 1, mix(pal::PANEL, pal::AMBER, 0.35)); }
            g.text(x, y, label, if *lit { pal::TEAL } else if hover { pal::SAND } else { pal::AMBER });
            self.hits.push(Hit { x, y, w: 10, h: 1, action: *action });
        }
        g.text(5, 35, "Мишею: натискання не проходять через", pal::MUTED);
        g.text(5, 36, "клавіатурний стек, хук-кейлогер їх не бачить.", pal::MUTED);

        self.graph(g);
    }

    fn graph(&self, g: &mut Grid) {
        g.frame(68, 28, 35, 10, pal::LINE, "ЗАТРИМКА / ЧАС", pal::AMBER);
        let height = |ms: f32| (((ms.max(0.01).log10() + 2.0) / 4.0 * 8.0).ceil() as usize).clamp(1, 8);
        let limit = height(LATENCY_LIMIT_MS);
        for x in 75..101 { if x % 2 == 0 { g.put(x, 37 - limit, '-', pal::LINE); } }
        g.text(70, 29, "100", pal::MUTED);
        g.text(70, 33, "  1", pal::MUTED);
        g.text(70, 36, ".01", pal::MUTED);
        let skip = self.history.len().saturating_sub(26);
        for (i, &ms) in self.history[skip..].iter().enumerate() {
            let h = height(ms);
            let col = if ms >= LATENCY_LIMIT_MS { pal::PINK } else { pal::TEAL };
            for r in 0..h {
                let c = if r + 1 == h { '*' } else { '|' };
                g.put(75 + i, 36 - r, c, mix(pal::TEAL_D, col, (r + 1) as f32 / h as f32));
            }
        }
    }

    fn node(g: &mut Grid, x: usize, y: usize, w: usize, label: &str, col: Rgb) {
        g.frame(x, y, w, 3, col, "", col);
        let n = label.chars().count();
        g.text(x + (w - n) / 2, y + 1, label, col);
    }

    fn demo_panel(&self, g: &mut Grid, t: f32) {
        let prot = guard::is_protected();
        let accent = if prot { pal::TEAL } else { pal::PINK };
        g.frame(1, 20, 102, 18, accent, "НАОЧНЕ ДЕМО: ШЛЯХ КЛАВІШІ", pal::AMBER);
        let (step, col) = match demo_step(self.stolen_open, prot, self.demo_blocked) {
            0 => ("КРОК 1/3  Надрукуй будь-яке слово: шпигун його вкраде", pal::AMBER),
            1 => ("КРОК 2/3  Натисни F3, щоб увімкнути захист", pal::AMBER),
            2 => ("КРОК 3/3  Надрукуй ще раз: шпигун більше нічого не отримає", pal::TEAL),
            _ => ("ГОТОВО  Клавіші зупиняються на KeyGuard. F3 вимкне захист, F7 закриє демо", pal::TEAL),
        };
        g.text(4, 21, step, col);

        let (kg_note, spy_note, app_note) = if prot { ("БЛОКУЄ", "ОСЛІП", "нічого") }
            else { ("ПРОПУСКАЄ", "БАЧИТЬ ВСЕ", "отримує") };
        g.text(27, 23, kg_note, accent);
        g.text(46, 23, spy_note, if prot { pal::TEAL_D } else { pal::PINK });
        g.text(70, 23, app_note, pal::MUTED);

        Self::node(g, 3, 24, 14, "КЛАВІАТУРА", pal::AMBER);
        Self::node(g, 25, 24, 12, "KEYGUARD", pal::TEAL);
        Self::node(g, 46, 24, 10, "ШПИГУН", if prot { pal::TEAL_D } else { pal::PINK });
        Self::node(g, 66, 24, 14, "ПРОГРАМА", if prot { pal::LINE } else { pal::AMBER });
        for x in 17..24 { g.put(x, 25, '=', pal::AMBER); }
        g.put(24, 25, '>', pal::AMBER);
        for x in 37..46 { g.put(x, 25, if prot { 'X' } else { '=' }, if prot { pal::PINK } else { pal::AMBER }); }
        for x in 56..66 { g.put(x, 25, if prot { '.' } else { '=' }, if prot { pal::LINE } else { pal::AMBER }); }

        let lower = if prot { pal::TEAL } else { pal::LINE };
        for y in 27..29 { g.put(31, y, '|', lower); }
        Self::node(g, 25, 29, 12, "ШИФР", lower);
        for x in 37..46 { g.put(x, 30, '=', lower); }
        g.frame(46, 29, 54, 3, lower, "", lower);
        let mask = "*".repeat(self.buffer.len().min(50));
        if self.show {
            let plain = self.buffer.reveal();
            let start = plain.char_indices().rev().nth(49).map_or(0, |x| x.0);
            g.text(48, 30, &plain[start..], pal::SAND);
        } else { g.text(48, 30, &mask, pal::SAND); }

        for p in &self.packets {
            let k = ((t - p.born) / PACKET_LIFE_S).clamp(0.0, 1.0);
            if t < p.born { continue; }
            if !p.blocked {
                let x = (17.0 + 49.0 * k) as usize;

                if !(25..37).contains(&x) && !(46..56).contains(&x) { g.put(x, 25, p.ch, pal::SAND); }
            } else if k < 0.3 {
                g.put((17.0 + 8.0 * k / 0.3) as usize, 25, p.ch, pal::SAND);
            } else if k < 0.45 {
                g.text(37, 25, "#########", pal::SAND);
            } else if k < 0.65 {
                g.put(31, if k < 0.55 { 27 } else { 28 }, p.ch, pal::SAND);
            } else {
                g.put((37.0 + 9.0 * (k - 0.65) / 0.35) as usize, 30, p.ch, pal::SAND);
            }
        }

        let stolen = guard::spy_text();
        let e = g.text(4, 32, "ШПИГУН ВКРАВ: ", pal::MUTED);
        g.text(e, 32, &tail(&stolen, 80), pal::PINK);
        g.text(4, 33, if prot { "ЧОМУ: KeyGuard повернув 1 і не передав подію далі, тому до шпигуна вона не дійшла." }
                      else { "ЧОМУ: KeyGuard передав подію далі (CallNextHookEx), і шпигун її прочитав." }, pal::TEXT);
        g.text(4, 35, "F3 захист   F4 показати текст   F7 вийти", pal::AMBER);
        g.text(4, 36, &format!("ПІДСУМОК: без захисту вкрадено {}, із захистом {}, заблоковано KeyGuard: {}",
                               self.stolen_open, self.stolen_protected, self.demo_blocked), pal::SAND);
    }

    fn log_panel(&self, g: &mut Grid, t: f32) {
        g.frame(1, 38, 102, 8, pal::LINE, "ЖУРНАЛ ПОДІЙ", pal::AMBER);
        let skip = self.log.len().saturating_sub(6);
        for (i, l) in self.log[skip..].iter().enumerate() {
            let y = 39 + i;
            g.text(3, y, &l.time, pal::LINE);
            let age = (t - l.born) / 0.28;
            for (q, ch) in l.text.chars().take(87).enumerate() {
                let x = 13 + q;
                if age < 1.0 && q as f32 / 40.0 > age {
                    if (q as f32 / 40.0) < age + 0.3 { g.put(x, y, scramble(x, y, (t * 30.0) as u32), pal::TEAL); }
                } else { g.put(x, y, ch, l.col); }
            }
        }
    }

    fn overlay(&mut self, g: &mut Grid) {
        if self.help {
            self.hits.clear();
            let (x, y) = (14, 7);
            g.frame(x, y, 76, 31, pal::AMBER, "ДОВІДКА", pal::SAND);
            let text = [
                "KeyGuard ставить власний хук WH_KEYBOARD_LL і в захищеному режимі",
                "передає символи лише у своє поле, прибираючи подію з ланцюжка хуків.", "",
                "ПОРЯДОК РОБОТИ",
                " 1. F2 - запустити захист.",
                " 2. F3 - увімкнути захищений режим і ввести пароль.",
                " 3. F4 - показати або сховати текст, F6 - очистити поле.",
                " 4. F5 - перевірити систему на сторонні хуки.",
                " 5. F7 - наочне демо: показує шлях клавіші і що бачить кейлогер.",
                " 6. F8 - щит: захист набору в сумісних полях Windows,",
                "    навіть коли KeyGuard згорнуто. F9 - зберегти звіт про сеанс.", "",
                "ВАЖЛИВО",
                " - F3 діє в активному вікні KeyGuard, F8 - у сумісних полях.",
                " - Alt+Tab, Ctrl- і Win-комбінації працюють як завжди.",
                " - Кожні 3 с KeyGuard намагається повернути хук на початок.",
                " - Між цими перевірками новий хук може побачити клавіші.",
                " - Щит не захищає від драйверних і апаратних кейлогерів.", "",
                "ПОРІГ ДЕТЕКТОРА",
            ];
            for (i, l) in text.iter().enumerate() {
                let head = l.chars().all(|c| c.is_uppercase() || c == ' ') && !l.is_empty();
                g.text(x + 3, y + 2 + i, l, if head { pal::TEAL } else { pal::TEXT });
            }
            g.text(x + 3, y + 22, &format!(" Від {LATENCY_LIMIT_MS} мс - можлива дія хука. Оцінка за часом може бути хибною."), pal::TEXT);
            g.text(x + 3, y + 23, "ЗАВДАННЯ: захист введення від клавіатурних шпигунів за допомогою хуків", pal::TEAL);
            g.text(x + 3, y + 24, "Принцип: від перехоплення введення. Механізм: вбудований.", pal::MUTED);
            g.text(x + 3, y + 25, "Метод: хуки. Об'єкт: клавіатурне введення. Середовище: ОС Windows.", pal::MUTED);
            self.button(g, x + 32, y + 27, " ЗАКРИТИ ", Action::Close, pal::AMBER, true);
        } else if let Some(a) = self.alert.as_ref().map(|a| (a.title, a.lines.clone(), a.col)) {
            self.hits.clear();
            let h = a.1.len() + 7;
            let (x, y) = (24, (46 - h) / 2);
            g.frame(x, y, 56, h, a.2, a.0, a.2);
            for (i, l) in a.1.iter().enumerate() { g.text(x + 3, y + 2 + i, l, pal::TEXT); }
            self.button(g, x + 23, y + h - 4, "  OK  ", Action::Close, a.2, true);
        }
    }

    pub fn frame(&mut self, g: &mut Grid) {
        self.pump_guard();
        let t = self.t();
        self.sync_demo(t);
        if t >= self.next_check {
            if let Some(gd) = &self.guard {
                self.next_check = t + AUTO_PERIOD_S;
                gd.rehook();
                if self.spy.is_none() && self.scanning.is_none() && !self.auto_busy {
                    self.auto_busy = true;
                    guard::scan(if self.baseline.is_none() { SCAN_PROBES } else { AUTO_PROBES }, true);
                }
            }
        }
        g.clear();
        self.hits.clear();
        self.header(g, t);
        let running = self.guard.is_some();
        let prot = guard::is_protected();
        let mut x = 1;
        x = self.button(g, x, 9, if running { "F2 СТОП" } else { "F2 СТАРТ" }, Action::Power,
                        if running { pal::ORANGE } else { pal::AMBER }, true);
        x = self.button(g, x, 9, if prot { "F3 ПОЛЕ ТАК" } else { "F3 ПОЛЕ НІ" }, Action::Protect, pal::TEAL, running);
        x = self.button(g, x, 9, if guard::is_shield() { "F8 ЩИТ ТАК" } else { "F8 ЩИТ НІ" }, Action::Shield, pal::TEAL, running);
        let scan_label = match self.scanning {
            Some(n) => format!("F5 {:>3}%", n * 100 / SCAN_PROBES),
            None => "F5 СКАН".to_string(),
        };
        x = self.button(g, x, 9, &scan_label, Action::Scan, pal::TEAL, running);
        x = self.button(g, x, 9, if self.spy.is_some() { "F7 ВИЙТИ" } else { "F7 ДЕМО" }, Action::Spy, pal::PINK, running);
        x = self.button(g, x, 9, "F4 ВИД", Action::Show, pal::AMBER, true);
        x = self.button(g, x, 9, "F6 СТЕРТИ", Action::Clear, pal::AMBER, true);
        self.button(g, x, 9, "F9 ЗВІТ", Action::Report, pal::AMBER, true);
        self.stats(g);
        if self.spy.is_some() { self.demo_panel(g, t); } else { self.input_panel(g, t); self.vkeyboard(g); }
        self.log_panel(g, t);
        draw_backdrop(g, t);
        self.overlay(g);
        let it = self.intro_time();
        if it < INTRO_END { draw_intro(g, it, self.hook_ok); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump(g: &Grid) -> String {
        (20..38).map(|y| (0..g.cols).map(|x| g.cells[y * g.cols + x].ch).collect::<String>() + "\n").collect()
    }

    #[test]
    fn demo_steps_follow_the_user() {
        assert_eq!(demo_step(0, false, 0), 0);
        assert_eq!(demo_step(7, false, 0), 1);
        assert_eq!(demo_step(7, true, 0), 2);
        assert_eq!(demo_step(7, true, 6), 3);
    }

    #[test]
    fn demo_layout_renders_both_states() {
        let mut a = App::new();
        a.stolen_open = 7;
        a.demo_blocked = 6;
        for c in "tyrell".chars() { a.buffer.push(c); }
        a.packets.push(Packet { ch: 'd', born: 0.8, blocked: false });
        let mut g = Grid::new(104, 46);
        a.demo_panel(&mut g, 1.0);
        let open = dump(&g);
        println!("{open}");
        assert!(open.contains("ПРОПУСКАЄ") && open.contains("KEYGUARD"));
        guard::set_protected(true);
        g.clear();
        a.packets = vec![Packet { ch: '*', born: 0.8, blocked: true }];
        a.demo_panel(&mut g, 1.0);
        guard::set_protected(false);
        let closed = dump(&g);
        println!("{closed}");
        assert!(closed.contains("БЛОКУЄ") && (closed.contains("XXXX") || closed.contains("####")));
    }

    #[test]
    fn verdict_thresholds() {
        assert!(matches!(classify(2.0, 0.2, 0.15), Verdict::Slow));
        assert!(matches!(classify(0.1, 0.066, 0.066), Verdict::Hook));
        assert!(matches!(classify(0.05, 0.11, 0.15), Verdict::Clean));
        assert!(matches!(classify(0.3, 0.21, 0.15), Verdict::Hook));
        assert!(matches!(classify(25.0, 25.0, 0.15), Verdict::Slow));
    }
}
