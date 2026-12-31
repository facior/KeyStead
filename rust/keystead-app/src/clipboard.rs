//! Schowek z automatycznym czyszczeniem. W Windows sekrety są oznaczane formatami, które wykluczają je
//! z historii schowka (Win+V), synchronizacji w chmurze i monitorów schowka (jak KeePassXC / 1Password).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroizing;

static GENERATION: AtomicU64 = AtomicU64::new(0);
static LAST: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::{GlobalFree, HANDLE};
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;

    fn open() -> bool {
        for _ in 0..10 {
            // SAFETY: wywołanie WinAPI bez wskaźników.
            if unsafe { OpenClipboard(std::ptr::null_mut()) } != 0 {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    unsafe fn set(fmt: u32, payload: &[u8]) -> bool {
        let handle = GlobalAlloc(GMEM_MOVEABLE, payload.len());
        if handle.is_null() {
            return false;
        }
        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            GlobalFree(handle);
            return false;
        }
        std::ptr::copy_nonoverlapping(payload.as_ptr(), ptr as *mut u8, payload.len());
        GlobalUnlock(handle);
        if SetClipboardData(fmt, handle as HANDLE).is_null() {
            GlobalFree(handle); // własność przechodzi na system tylko przy sukcesie
            return false;
        }
        true
    }

    pub fn write(text: &str, exclude: bool) -> bool {
        if !open() {
            return false;
        }
        // SAFETY: schowek otwarty; bufory żyją do końca wywołań.
        unsafe {
            EmptyClipboard();
            let mut ok = true;
            if !text.is_empty() {
                let mut wide: Vec<u8> = text.encode_utf16().chain(std::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect();
                ok = set(CF_UNICODETEXT as u32, &wide);
                wide.iter_mut().for_each(|b| *b = 0);
                if exclude {
                    for name in ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"] {
                        let w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                        let fmt = RegisterClipboardFormatW(w.as_ptr());
                        if fmt != 0 {
                            set(fmt, &0u32.to_le_bytes());
                        }
                    }
                }
            }
            CloseClipboard();
            ok
        }
    }

    /// Obrazek ze schowka (format CF_DIB) – np. zrzut zrobiony klawiszami Win+Shift+S.
    pub fn read_dib() -> Option<Vec<u8>> {
        use windows_sys::Win32::System::Memory::GlobalSize;
        const CF_DIB: u32 = 8;
        if !open() {
            return None;
        }
        // SAFETY: schowek otwarty; czytamy dokładnie GlobalSize bajtów zablokowanego bloku.
        unsafe {
            let h = GetClipboardData(CF_DIB);
            let mut out = None;
            if !h.is_null() {
                let ptr = GlobalLock(h as _) as *const u8;
                if !ptr.is_null() {
                    let len = GlobalSize(h as _);
                    if len > 0 && len < 512 * 1024 * 1024 {
                        out = Some(std::slice::from_raw_parts(ptr, len).to_vec());
                    }
                    GlobalUnlock(h as _);
                }
            }
            CloseClipboard();
            out
        }
    }

    pub fn read() -> Option<String> {
        if !open() {
            return None;
        }
        // SAFETY: schowek otwarty; dane CF_UNICODETEXT kończą się zerem.
        unsafe {
            let h = GetClipboardData(CF_UNICODETEXT as u32);
            let result = if h.is_null() {
                None
            } else {
                let ptr = GlobalLock(h as _) as *const u16;
                if ptr.is_null() {
                    None
                } else {
                    let mut len = 0;
                    while *ptr.add(len) != 0 {
                        len += 1;
                    }
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                    GlobalUnlock(h as _);
                    Some(s)
                }
            };
            CloseClipboard();
            result
        }
    }
}

/// Tekst ze schowka (np. wklejona paczka lub wizytówka).
pub fn read_text() -> Option<String> {
    win::read()
}

#[cfg(windows)]
pub fn read_image() -> Option<Vec<u8>> {
    win::read_dib()
}

#[cfg(not(windows))]
pub fn read_image() -> Option<Vec<u8>> {
    None
}

#[cfg(not(windows))]
mod win {
    pub fn write(_text: &str, _exclude: bool) -> bool {
        false
    }
    pub fn read() -> Option<String> {
        None
    }
}

/// Kopiuje sekret i planuje wyczyszczenie po `clear_after` sekundach (0 = bez czyszczenia).
pub fn copy_secret(text: &str, clear_after: u64) -> bool {
    let ok = win::write(text, true);
    let gen = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    *LAST.lock().unwrap() = Some(Zeroizing::new(text.to_string()));
    if clear_after > 0 {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(clear_after));
            if GENERATION.load(Ordering::SeqCst) == gen {
                clear();
            }
        });
    }
    ok
}

/// Usuwa ze schowka sekret skopiowany przez aplikację (cudzej zawartości nie rusza).
pub fn clear() {
    let mut last = LAST.lock().unwrap();
    if let Some(secret) = last.take() {
        if win::read().as_deref() == Some(secret.as_str()) {
            win::write("", false);
        }
    }
}
