//! Windows dla szybkiego dostępu: globalne skróty (RegisterHotKey we własnym wątku), aktywne okno,
//! proces okna, wysunięcie okienka na wierzch i wpisywanie (SendInput, znaki Unicode).

use keystead_core::autotype::{parse_hotkey, Key, Keyboard};
use std::collections::HashMap;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HWND};
use windows_sys::Win32::System::Threading::{
    AttachThreadInput, GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, RegisterHotKey, SendInput, SetActiveWindow, SetFocus, UnregisterHotKey, INPUT, INPUT_0,
    INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOD_NOREPEAT, VK_CONTROL, VK_LWIN, VK_MENU,
    VK_RETURN, VK_RWIN, VK_SHIFT, VK_TAB,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, GetForegroundWindow, GetMessageW, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
    IsWindow, PostThreadMessageW, SetForegroundWindow, MSG, WM_HOTKEY, WM_QUIT,
};

fn hwnd(h: isize) -> HWND {
    h as HWND
}

/// (uchwyt, tytuł) okna, w którym użytkownik pracuje.
pub fn foreground_window() -> (isize, String) {
    unsafe {
        let h = GetForegroundWindow();
        if h.is_null() {
            return (0, String::new());
        }
        let len = GetWindowTextLengthW(h).max(0) as usize;
        let mut buf = vec![0u16; len + 1];
        let n = GetWindowTextW(h, buf.as_mut_ptr(), buf.len() as i32).max(0) as usize;
        (h as isize, String::from_utf16_lossy(&buf[..n]))
    }
}

pub fn window_pid(h: isize) -> u32 {
    let mut pid = 0u32;
    if h != 0 {
        unsafe { GetWindowThreadProcessId(hwnd(h), &mut pid) };
    }
    pid
}

/// Nazwa pliku programu (małymi literami), np. `msedge.exe`.
pub fn process_name(pid: u32) -> String {
    if pid == 0 {
        return String::new();
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return String::new();
        }
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0;
        CloseHandle(handle);
        if !ok {
            return String::new();
        }
        let path = String::from_utf16_lossy(&buf[..size as usize]);
        path.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase()
    }
}

/// Wysunięcie własnego okna z fokusem klawiatury. Windows blokuje to programom w tle; chwilowe połączenie
/// kolejki wejścia z wątkiem aktywnego okna (AttachThreadInput) jest standardowym, dozwolonym obejściem.
pub fn force_foreground(h: isize) -> bool {
    unsafe {
        let fg = GetForegroundWindow();
        if fg as isize == h {
            return true;
        }
        let ours = GetCurrentThreadId();
        let theirs = if fg.is_null() { 0 } else { GetWindowThreadProcessId(fg, std::ptr::null_mut()) };
        let attached = theirs != 0 && theirs != ours && AttachThreadInput(ours, theirs, 1) != 0;
        BringWindowToTop(hwnd(h));
        SetForegroundWindow(hwnd(h));
        SetActiveWindow(hwnd(h));
        SetFocus(hwnd(h));
        if attached {
            AttachThreadInput(ours, theirs, 0);
        }
        GetForegroundWindow() as isize == h
    }
}

pub fn activate_window(h: isize) -> bool {
    unsafe { h != 0 && IsWindow(hwnd(h)) != 0 && SetForegroundWindow(hwnd(h)) != 0 }
}

// ------------------------------------------------------------------ wpisywanie

fn key_input(vk: u16, scan: u16, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 { ki: KEYBDINPUT { wVk: vk, wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: 0 } },
    }
}

fn send(inputs: &[INPUT]) {
    unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), std::mem::size_of::<INPUT>() as i32) };
}

/// Prawdziwa klawiatura Windows dla `autotype::perform`.
pub struct WinKeyboard;

impl Keyboard for WinKeyboard {
    fn foreground(&mut self) -> isize {
        unsafe { GetForegroundWindow() as isize }
    }

    fn activate(&mut self, h: isize) -> bool {
        activate_window(h)
    }

    /// Czeka, aż użytkownik puści Ctrl/Shift/Alt/Win ze skrótu (inaczej wpisywane znaki byłyby skrótami).
    fn wait_modifiers_released(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let held = [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN]
                .iter()
                .any(|&vk| unsafe { GetAsyncKeyState(i32::from(vk)) } as u16 & 0x8000 != 0);
            if !held {
                return;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// Znaki Unicode – niezależnie od układu klawiatury, także polskie znaki.
    fn type_text(&mut self, text: &str) {
        for unit in text.encode_utf16() {
            send(&[key_input(0, unit, KEYEVENTF_UNICODE), key_input(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP)]);
            std::thread::sleep(Duration::from_millis(4));
        }
    }

    fn press(&mut self, key: Key) {
        let vk = match key {
            Key::Tab => VK_TAB,
            Key::Enter => VK_RETURN,
        };
        send(&[key_input(vk, 0, 0), key_input(vk, 0, KEYEVENTF_KEYUP)]);
    }

    fn sleep_ms(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

// ------------------------------------------------------------------ globalne skróty

/// Skróty zarejestrowane we własnym wątku z pętlą komunikatów. `dispatch` dostaje nazwę skrótu.
pub struct HotkeyManager {
    thread_id: u32,
    handle: Option<std::thread::JoinHandle<()>>,
    pub registered: HashMap<String, bool>,
}

impl HotkeyManager {
    /// hotkeys: nazwa → „Ctrl+Shift+Space”. W `registered` – które się udało (inne mogą być zajęte).
    pub fn start(hotkeys: &[(String, String)], dispatch: impl Fn(&str) + Send + 'static) -> Self {
        let mut registered = HashMap::new();
        let mut wanted: Vec<(i32, String, u32, u32)> = Vec::new();
        for (i, (name, text)) in hotkeys.iter().enumerate() {
            match parse_hotkey(text) {
                Ok((mods, key)) => wanted.push((i as i32 + 1, name.clone(), mods, key)),
                Err(_) => {
                    registered.insert(name.clone(), false);
                }
            }
        }
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("keystead-hotkeys".into())
            .spawn(move || unsafe {
                let mut result = Vec::new();
                for (id, name, mods, key) in &wanted {
                    let ok = RegisterHotKey(std::ptr::null_mut(), *id, *mods | MOD_NOREPEAT, *key) != 0;
                    result.push((name.clone(), ok));
                }
                let _ = tx.send((GetCurrentThreadId(), result));
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    if msg.message == WM_HOTKEY {
                        if let Some((_, name, ..)) = wanted.iter().find(|w| w.0 as usize == msg.wParam) {
                            dispatch(name);
                        }
                    }
                }
                for (id, ..) in &wanted {
                    UnregisterHotKey(std::ptr::null_mut(), *id);
                }
            })
            .ok();
        let mut thread_id = 0;
        if let Ok((tid, result)) = rx.recv_timeout(Duration::from_secs(3)) {
            thread_id = tid;
            registered.extend(result);
        }
        Self { thread_id, handle, registered }
    }

    pub fn stop(&mut self) {
        if self.thread_id != 0 {
            unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0) };
            self.thread_id = 0;
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.registered.clear();
    }
}

impl Drop for HotkeyManager {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rejestracja i zwolnienie rzadkiego skrótu – bez naciskania klawiszy.
    #[test]
    fn registers_and_releases_hotkey() {
        let keys = [("test".to_string(), "Ctrl+Shift+Alt+F23".to_string()), ("zly".to_string(), "Spacja".to_string())];
        let mut first = HotkeyManager::start(&keys, |_| {});
        assert_eq!(first.registered.get("zly"), Some(&false));
        if first.registered.get("test") != Some(&true) {
            return; // skrót zajęty przez inny program – nic do sprawdzenia
        }
        let second = HotkeyManager::start(&keys[..1], |_| {});
        assert_eq!(second.registered.get("test"), Some(&false), "ten sam skrót nie może być zarejestrowany dwa razy");
        drop(second);
        first.stop();
        let again = HotkeyManager::start(&keys[..1], |_| {});
        assert_eq!(again.registered.get("test"), Some(&true), "po stop() skrót jest wolny");
    }

    #[test]
    fn own_process_name() {
        let me = process_name(std::process::id());
        assert!(me.ends_with(".exe"), "{me}");
    }
}
