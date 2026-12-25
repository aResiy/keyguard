#![cfg_attr(not(test), windows_subsystem = "windows")]

mod app;
mod crypto;
mod eye;
mod gfx;
mod guard;

use std::cell::RefCell;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Graphics::Dwm::{DwmFlush, DwmSetWindowAttribute};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::Sleep;
use windows_sys::Win32::UI::HiDpi::{SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_SYSTEM_AWARE};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const COLS: usize = 104;
const ROWS: usize = 46;

enum Input { Key(u16), Move(i32, i32), Click, Quit }

thread_local! { static INPUT: RefCell<Vec<Input>> = const { RefCell::new(Vec::new()) }; }

unsafe extern "system" fn wndproc(h: HWND, m: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    let ev = match m {
        WM_KEYDOWN => Some(Input::Key(w as u16)),
        WM_MOUSEMOVE => Some(Input::Move((l & 0xFFFF) as i16 as i32, ((l >> 16) & 0xFFFF) as i16 as i32)),
        WM_LBUTTONDOWN => Some(Input::Click),
        WM_CLOSE => Some(Input::Quit),
        WM_ERASEBKGND => return 1,
        _ => None,
    };
    match ev {
        Some(e) => { INPUT.with(|q| q.borrow_mut().push(e)); 0 }
        None => DefWindowProcW(h, m, w, l),
    }
}

fn main() {
    unsafe {
        SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_SYSTEM_AWARE);

        let (sw, sh) = (GetSystemMetrics(SM_CXSCREEN) as usize, GetSystemMetrics(SM_CYSCREEN) as usize);
        let mut px = 40;
        let (font, cw, ch) = loop {
            let f = gfx::make_font(px);
            if (f.1 * COLS + 40 <= sw && f.2 * ROWS + 110 <= sh) || px <= 10 { break f; }
            px -= 1;
        };

        let inst = GetModuleHandleW(std::ptr::null());
        let class: Vec<u16> = "KeyGuardWindow\0".encode_utf16().collect();
        let title: Vec<u16> = "KeyGuard\0".encode_utf16().collect();
        let mut wc: WNDCLASSW = std::mem::zeroed();
        wc.lpfnWndProc = Some(wndproc);
        wc.hInstance = inst;
        wc.lpszClassName = class.as_ptr();
        wc.hCursor = LoadCursorW(std::ptr::null_mut(), IDC_ARROW);
        wc.hIcon = LoadIconW(inst, 1 as _);
        RegisterClassW(&wc);

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut r = RECT { left: 0, top: 0, right: (cw * COLS) as i32, bottom: (ch * ROWS) as i32 };
        AdjustWindowRect(&mut r, style, 0);
        let (ww, wh) = (r.right - r.left, r.bottom - r.top);
        let hwnd = CreateWindowExW(0, class.as_ptr(), title.as_ptr(), style,
            (sw as i32 - ww) / 2, ((sh as i32 - wh) / 2 - 16).max(0), ww, wh,
            std::ptr::null_mut(), std::ptr::null_mut(), inst, std::ptr::null());
        if hwnd.is_null() { return; }

        let dark: i32 = 1;
        DwmSetWindowAttribute(hwnd, 20, &dark as *const _ as _, 4);
        let caption: u32 = 0x000D_0806;
        DwmSetWindowAttribute(hwnd, 35, &caption as *const _ as _, 4);

        let mut gfx = gfx::Gfx::new(font, cw, ch, COLS, ROWS);
        let mut grid = gfx::Grid::new(COLS, ROWS);
        let mut app = app::App::new();
        app.hwnd = hwnd as isize;
        guard::set_app_window(hwnd as isize);
        ShowWindow(hwnd, SW_SHOW);

        let mut msg: MSG = std::mem::zeroed();
        'main: loop {
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                if msg.message == WM_QUIT { break 'main; }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            for e in INPUT.with(|q| std::mem::take(&mut *q.borrow_mut())) {
                match e {
                    Input::Key(vk) => app.on_key(vk),
                    Input::Move(x, y) => app.on_mouse((x.max(0) as usize / cw, y.max(0) as usize / ch)),
                    Input::Click => app.on_click(),
                    Input::Quit => break 'main,
                }
            }
            if IsIconic(hwnd) != 0 { app.frame(&mut grid); Sleep(50); continue; }
            app.frame(&mut grid);
            gfx.render(&grid);
            gfx.present(hwnd);
            if DwmFlush() < 0 { Sleep(16); }
        }
        drop(app);
    }
}
