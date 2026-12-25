use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{mpsc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, GetCurrentThreadId, SetThreadPriority, THREAD_PRIORITY_TIME_CRITICAL,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use zeroize::{Zeroize, Zeroizing};

pub const LATENCY_LIMIT_MS: f32 = 2.0;

pub const HOOK_MARGIN_MS: f32 = 0.03;
pub const SCAN_PROBES: usize = 25;
pub const AUTO_PROBES: usize = 9;
const WM_REHOOK: u32 = WM_APP + 1;
const SPY_MAX: usize = 180;

pub enum Event {
    Char(char),
    Back,
    Key(u16),
    ShieldFailed,
    ScanProgress(usize),
    ScanDone { median: f32, downstream: f32, spread: f32, min: f32, max: f32, auto: bool },
    ScanFailed { auto: bool },
}

static QUEUE: Mutex<VecDeque<Event>> = Mutex::new(VecDeque::new());
static PROTECTED: AtomicBool = AtomicBool::new(false);
static SHIELD: AtomicBool = AtomicBool::new(false);
static SHIELDED: AtomicU64 = AtomicU64::new(0);
static APP_HWND: AtomicIsize = AtomicIsize::new(0);
static BLOCKED: AtomicU64 = AtomicU64::new(0);
static TOTAL: AtomicU64 = AtomicU64::new(0);
static PROBE_START: AtomicU64 = AtomicU64::new(0);
static PROBE_RESULT: AtomicU64 = AtomicU64::new(0);
static PROBE_DOWN: AtomicU64 = AtomicU64::new(0);
static SHIFT_MASK: AtomicU32 = AtomicU32::new(0);
static CAPS: AtomicBool = AtomicBool::new(false);
static SPY_TEXT: Mutex<Vec<char>> = Mutex::new(Vec::new());
static SPY_EVENTS: AtomicU64 = AtomicU64::new(0);
static SCAN_LOCK: Mutex<()> = Mutex::new(());

static HIDDEN_DOWN: [AtomicBool; 256] = [const { AtomicBool::new(false) }; 256];

fn now_ns() -> u64 {
    static BASE: OnceLock<Instant> = OnceLock::new();
    BASE.get_or_init(Instant::now).elapsed().as_nanos() as u64 + 1
}

fn push(e: Event) {

    if let Ok(mut q) = QUEUE.lock() { q.push_back(e); }
}

pub fn drain() -> Vec<Event> {
    QUEUE.lock().map(|mut q| q.drain(..).collect()).unwrap_or_default()
}

pub fn blocked() -> u64 { BLOCKED.load(SeqCst) }
pub fn total() -> u64 { TOTAL.load(SeqCst) }
pub fn is_protected() -> bool { PROTECTED.load(SeqCst) }
pub fn is_shield() -> bool { SHIELD.load(SeqCst) }
pub fn set_shield(on: bool) {
    CAPS.store(unsafe { GetKeyState(VK_CAPITAL as i32) } & 1 != 0, SeqCst);
    SHIELD.store(on, SeqCst);
}
pub fn shielded() -> u64 { SHIELDED.load(SeqCst) }
pub fn set_app_window(hwnd: isize) { APP_HWND.store(hwnd, SeqCst); }
pub fn spy_events() -> u64 { SPY_EVENTS.load(SeqCst) }
pub fn spy_text() -> Zeroizing<Vec<char>> {
    Zeroizing::new(SPY_TEXT.lock().map(|t| t.clone()).unwrap_or_default())
}

pub fn set_protected(on: bool) {
    CAPS.store(unsafe { GetKeyState(VK_CAPITAL as i32) } & 1 != 0, SeqCst);
    PROTECTED.store(on, SeqCst);
}

fn held(vk: u16) -> bool { unsafe { GetAsyncKeyState(vk as i32) < 0 } }
fn app_is_active() -> bool {
    unsafe { GetForegroundWindow() as isize == APP_HWND.load(SeqCst) }
}

unsafe fn to_char(vk: u32, scan: u32) -> Option<char> {
    let mut state = [0u8; 256];
    if SHIFT_MASK.load(SeqCst) != 0 { state[VK_SHIFT as usize] = 0x80; }
    if CAPS.load(SeqCst) { state[VK_CAPITAL as usize] = 1; }
    let thread = GetWindowThreadProcessId(GetForegroundWindow(), std::ptr::null_mut());
    let layout = GetKeyboardLayout(thread);
    let mut out = [0u16; 8];

    let n = ToUnicodeEx(vk, scan, state.as_ptr(), out.as_mut_ptr(), 8, 4, layout);
    if n != 1 { return None; }
    char::from_u32(out[0] as u32).filter(|c| !c.is_control())
}

unsafe fn shield_target() -> Option<HWND> {
    let fg = GetForegroundWindow();
    if fg.is_null() || fg as isize == APP_HWND.load(SeqCst) { return None; }
    let mut gi: GUITHREADINFO = std::mem::zeroed();
    gi.cbSize = std::mem::size_of::<GUITHREADINFO>() as u32;
    let thread = GetWindowThreadProcessId(fg, std::ptr::null_mut());
    let target = if GetGUIThreadInfo(thread, &mut gi) != 0 && !gi.hwndFocus.is_null() { gi.hwndFocus } else { fg };
    let mut buf = [0u16; 64];
    let n = GetClassNameW(target, buf.as_mut_ptr(), 64);
    let class = String::from_utf16_lossy(&buf[..n.max(0) as usize]).to_lowercase();
    let ok = class.contains("edit") || class.starts_with("chrome_")
        || class.starts_with("mozillawindowclass");
    ok.then_some(target)
}

unsafe fn pass(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam)
}

unsafe extern "system" fn hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 {
        let kb = &*(lparam as *const KBDLLHOOKSTRUCT);
        let vk = kb.vkCode;
        let down = wparam as u32 == WM_KEYDOWN || wparam as u32 == WM_SYSKEYDOWN;

        if vk == VK_F24 as u32 {
            let t0 = if down { PROBE_START.swap(0, SeqCst) } else { 0 };
            let arrived = now_ns();
            pass(code, wparam, lparam);
            if t0 != 0 {
                let downstream = now_ns() - arrived;
                PROBE_DOWN.store(downstream, SeqCst);
                PROBE_RESULT.store(arrived - t0 + downstream, SeqCst);
            }
            return 1;
        }
        if down { TOTAL.fetch_add(1, SeqCst); }

        let bit = match vk as u16 { VK_LSHIFT => 1, VK_RSHIFT => 2, VK_SHIFT => 4, _ => 0 };
        if bit != 0 {
            if down { SHIFT_MASK.fetch_or(bit, SeqCst); } else { SHIFT_MASK.fetch_and(!bit, SeqCst); }
        }
        if vk == VK_CAPITAL as u32 && down { CAPS.fetch_xor(true, SeqCst); }
        let slot = &HIDDEN_DOWN[(vk & 0xFF) as usize];
        if !down && slot.swap(false, SeqCst) { return 1; }

        let active = PROTECTED.load(SeqCst) && app_is_active();
        let system_combo = kb.flags & LLKHF_ALTDOWN != 0
            || matches!(vk as u16, VK_LCONTROL | VK_RCONTROL | VK_CONTROL | VK_LWIN | VK_RWIN
                                 | VK_LMENU | VK_RMENU | VK_MENU)
            || held(VK_CONTROL) || held(VK_LWIN) || held(VK_RWIN);

        if active && down && !system_combo {
            slot.store(true, SeqCst);
            match vk as u16 {
                VK_LSHIFT | VK_RSHIFT | VK_SHIFT | VK_CAPITAL => {}
                VK_BACK => { push(Event::Back); BLOCKED.fetch_add(1, SeqCst); }
                VK_ESCAPE | VK_RETURN | VK_F1..=VK_F12 => push(Event::Key(vk as u16)),
                _ => {
                    if let Some(c) = to_char(vk, kb.scanCode) { push(Event::Char(c)); }
                    BLOCKED.fetch_add(1, SeqCst);
                }
            }
            return 1;
        }

        if SHIELD.load(SeqCst) && down && !system_combo && !app_is_active() {
            if let Some(target) = shield_target() {
                if let Some(c) = to_char(vk, kb.scanCode) {
                    let mut units = [0u16; 2];
                    slot.store(true, SeqCst);
                    for u in c.encode_utf16(&mut units).iter() {
                        if PostMessageW(target, WM_CHAR, *u as WPARAM,
                            (1 | (kb.scanCode << 16)) as LPARAM) == 0 {
                            push(Event::ShieldFailed);
                            return 1;
                        }
                    }
                    SHIELDED.fetch_add(1, SeqCst);
                    return 1;
                }
            }
        }
    }
    pass(code, wparam, lparam)
}

unsafe extern "system" fn spy_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 && wparam as u32 == WM_KEYDOWN && app_is_active() {
        let kb = &*(lparam as *const KBDLLHOOKSTRUCT);
        if kb.vkCode != VK_F24 as u32 {
            if let Some(c) = to_char(kb.vkCode, kb.scanCode) {
                SPY_EVENTS.fetch_add(1, SeqCst);
                if let Ok(mut t) = SPY_TEXT.lock() {
                    if t.len() >= SPY_MAX { t.remove(0); }
                    t.push(c);
                }
            }
        }
    }
    pass(code, wparam, lparam)
}

type Proc = unsafe extern "system" fn(i32, WPARAM, LPARAM) -> LRESULT;

struct HookThread { thread_id: u32, handle: Option<JoinHandle<()>> }

impl HookThread {
    fn start(proc_: Proc) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || unsafe {
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
            let mut msg: MSG = std::mem::zeroed();
            PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_NOREMOVE);
            let module = GetModuleHandleW(std::ptr::null());
            let mut hook = SetWindowsHookExW(WH_KEYBOARD_LL, Some(proc_), module, 0);
            if hook.is_null() { let _ = tx.send(Err(())); return; }
            let _ = tx.send(Ok(GetCurrentThreadId()));
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                if msg.message == WM_REHOOK {

                    let fresh = SetWindowsHookExW(WH_KEYBOARD_LL, Some(proc_), module, 0);
                    if !fresh.is_null() { UnhookWindowsHookEx(hook); hook = fresh; }
                } else {
                    DispatchMessageW(&msg);
                }
            }
            UnhookWindowsHookEx(hook);
        });
        match rx.recv() {
            Ok(Ok(thread_id)) => Ok(Self { thread_id, handle: Some(handle) }),
            _ => Err("Система відхилила встановлення хука".into()),
        }
    }
}

impl Drop for HookThread {
    fn drop(&mut self) {
        unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0); }
        if let Some(h) = self.handle.take() { let _ = h.join(); }
    }
}

pub fn preflight() -> bool {
    HookThread::start(hook_proc).is_ok()
}

pub struct Guard(HookThread);

impl Guard {
    pub fn start() -> Result<Self, String> {
        CAPS.store(unsafe { GetKeyState(VK_CAPITAL as i32) } & 1 != 0, SeqCst);
        HookThread::start(hook_proc).map(Guard)
    }

    pub fn rehook(&self) {
        unsafe { PostThreadMessageW(self.0.thread_id, WM_REHOOK, 0, 0); }
    }
}

impl Drop for Guard { fn drop(&mut self) { set_protected(false); SHIELD.store(false, SeqCst); } }

pub struct Spy(#[allow(dead_code)] HookThread);

impl Spy {

    pub fn start(guard: &Guard) -> Result<Self, String> {
        SPY_EVENTS.store(0, SeqCst);
        let spy = HookThread::start(spy_proc)?;
        guard.rehook();
        Ok(Spy(spy))
    }
}

impl Drop for Spy {
    fn drop(&mut self) {
        if let Ok(mut t) = SPY_TEXT.lock() { t.zeroize(); }
    }
}

fn send_probe() -> bool {
    let make = |flags| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: VK_F24, wScan: 0, dwFlags: flags, time: 0, dwExtraInfo: 0 } },
    };
    let inputs = [make(0), make(KEYEVENTF_KEYUP)];
    unsafe { SendInput(2, inputs.as_ptr(), std::mem::size_of::<INPUT>() as i32) == 2 }
}

fn median(v: &mut [f32]) -> f32 {
    v.sort_by(f32::total_cmp);
    v[v.len() / 2]
}

pub fn scan(probes: usize, auto: bool) {
    thread::spawn(move || {

        // Дві серії не мають використовувати один зонд одночасно.
        let _turn = SCAN_LOCK.lock();
        let (mut full, mut down) = (Vec::with_capacity(probes), Vec::with_capacity(probes));
        let mut misses = 0;
        for i in 0..probes {
            PROBE_RESULT.store(0, SeqCst);
            PROBE_START.store(now_ns(), SeqCst);
            if !send_probe() { push(Event::ScanFailed { auto }); return; }
            let deadline = Instant::now() + Duration::from_millis(400);
            let ns = loop {
                let r = PROBE_RESULT.load(SeqCst);
                if r != 0 { break r; }
                if Instant::now() > deadline { break 0; }
                thread::sleep(Duration::from_micros(200));
            };
            if ns == 0 {
                PROBE_START.store(0, SeqCst);
                misses += 1;
                if misses >= 3 { push(Event::ScanFailed { auto }); return; }
                full.push(400.0);
                down.push(400.0);
            } else {
                misses = 0;
                full.push(ns as f32 / 1e6);
                down.push(PROBE_DOWN.load(SeqCst) as f32 / 1e6);
            }
            if !auto { push(Event::ScanProgress(i + 1)); }
            thread::sleep(Duration::from_millis(12));
        }
        let m = median(&mut full);

        // median також сортує вибірку для обчислення квартилів.
        median(&mut down);
        let (p25, p75) = (down[down.len() / 4], down[down.len() * 3 / 4]);
        push(Event::ScanDone { median: m, downstream: p25, spread: p75 - p25,
                               min: full[0], max: full[full.len() - 1], auto });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_uses_middle_value() {
        assert_eq!(median(&mut [9.0, 0.1, 0.2]), 0.2);
    }
}
