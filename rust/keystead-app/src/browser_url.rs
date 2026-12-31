//! Adres strony otwartej w przeglądarce – dla bezpiecznego Autotype.
//!
//! Tytuł okna może ustawić dowolna strona (fałszywa strona banku może mieć tytuł „mBank”), dlatego przed
//! wpisaniem hasła w przeglądarce sprawdzamy prawdziwy adres z paska adresu. Odczyt przez UI Automation
//! (to samo, czego używają czytniki ekranu), a gdy zawiedzie – przez starszy MSAA (np. Opera GX).
//!
//! Ochrona przed podszyciem: strona może nadać polu formularza klasę/identyfikator paska adresu, dlatego pola
//! leżące w treści strony (wewnątrz elementu „Dokument”) są pomijane, a wynik jest przyjmowany tylko wtedy, gdy
//! zostaje dokładnie jedno pasujące pole – w przeciwnym razie adres jest „nieznany”.

use keystead_core::address_bar::{self, AccTree};
use std::collections::HashMap;
use std::sync::Mutex;
use windows::core::{Interface, BSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoUninitialize, IDispatch, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Accessibility::{
    AccessibleChildren, AccessibleObjectFromWindow, CUIAutomation, IAccessible, IUIAutomation, IUIAutomationElement,
    IUIAutomationTreeWalker, TreeScope_Descendants, UIA_AutomationIdPropertyId, UIA_ClassNamePropertyId,
    UIA_ComboBoxControlTypeId, UIA_DocumentControlTypeId, UIA_EditControlTypeId, UIA_PROPERTY_ID, UIA_ValueValuePropertyId,
};

#[derive(Clone, Copy)]
enum Locator {
    /// Chromium: pole klasy `OmniboxViewViews`.
    ClassName(&'static str),
    /// Firefox: pole o identyfikatorze `urlbar-input`.
    AutomationId(&'static str),
}

const CHROMIUM: Locator = Locator::ClassName("OmniboxViewViews");
const FIREFOX: Locator = Locator::AutomationId("urlbar-input");

fn locator(process: &str) -> Option<Locator> {
    match process {
        "chrome.exe" | "msedge.exe" | "brave.exe" | "opera.exe" | "vivaldi.exe" | "chromium.exe" | "yandex.exe" | "arc.exe" => Some(CHROMIUM),
        "firefox.exe" | "librewolf.exe" | "waterfox.exe" | "floorp.exe" | "zen.exe" | "tor.exe" => Some(FIREFOX),
        _ => None,
    }
}

pub fn is_browser(pid: u32) -> bool {
    locator(&crate::winsys::process_name(pid)).is_some()
}

// ------------------------------------------------------------------ UI Automation

fn inside_page(walker: &IUIAutomationTreeWalker, element: &IUIAutomationElement) -> bool {
    let mut current = element.clone();
    for _ in 0..60 {
        let Ok(parent) = (unsafe { walker.GetParentElement(&current) }) else { return false };
        if unsafe { parent.CurrentControlType() }.is_ok_and(|t| t == UIA_DocumentControlTypeId) {
            return true;
        }
        current = parent;
    }
    true // nienaturalnie głęboko – nie ufamy
}

fn uia_address(hwnd: HWND, how: Locator) -> windows::core::Result<Option<String>> {
    unsafe {
        let uia: IUIAutomation = CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)?;
        let root = uia.ElementFromHandle(hwnd)?;
        let (prop, value): (UIA_PROPERTY_ID, &str) = match how {
            Locator::ClassName(v) => (UIA_ClassNamePropertyId, v),
            Locator::AutomationId(v) => (UIA_AutomationIdPropertyId, v),
        };
        let cond = uia.CreatePropertyCondition(prop, &VARIANT::from(value))?;
        let found = root.FindAll(TreeScope_Descendants, &cond)?;
        let len = found.Length()?;
        if !(1..=20).contains(&len) {
            return Ok(None);
        }
        let walker = uia.RawViewWalker()?;
        let mut values: Vec<Option<String>> = Vec::new();
        for i in 0..len {
            let element = found.GetElement(i)?;
            let kind = element.CurrentControlType()?;
            if kind != UIA_EditControlTypeId && kind != UIA_ComboBoxControlTypeId {
                continue;
            }
            if inside_page(&walker, &element) {
                continue; // pole na stronie udające pasek adresu
            }
            let v = element.GetCurrentPropertyValue(UIA_ValueValuePropertyId)?;
            values.push(BSTR::try_from(&v).ok().map(|b| b.to_string()).filter(|s| !s.is_empty()));
        }
        // niejednoznacznie → adres nieznany
        Ok(if values.len() == 1 { values.pop().flatten() } else { None })
    }
}

// ------------------------------------------------------------------ MSAA (zapas)

const OBJID_CLIENT: u32 = 0xFFFF_FFFC;
const CHILDID_SELF: i32 = 0;

struct Msaa;

impl AccTree for Msaa {
    type Node = IAccessible;

    fn role(&self, node: &IAccessible) -> Option<i32> {
        let v = unsafe { node.get_accRole(&VARIANT::from(CHILDID_SELF)) }.ok()?;
        i32::try_from(&v).ok()
    }

    fn value(&self, node: &IAccessible) -> Option<String> {
        unsafe { node.get_accValue(&VARIANT::from(CHILDID_SELF)) }.ok().map(|b| b.to_string()).filter(|s| !s.is_empty())
    }

    fn children(&self, node: &IAccessible) -> Vec<Option<IAccessible>> {
        let count = unsafe { node.accChildCount() }.unwrap_or(0);
        if !(1..=2000).contains(&count) {
            return Vec::new();
        }
        let mut kids: Vec<VARIANT> = (0..count).map(|_| VARIANT::default()).collect();
        let mut got = 0i32;
        if unsafe { AccessibleChildren(node, 0, &mut kids, &mut got) }.is_err() {
            return Vec::new();
        }
        kids.truncate(got.max(0) as usize);
        kids.iter().map(|v| IDispatch::try_from(v).ok().and_then(|d| d.cast::<IAccessible>().ok())).collect()
    }
}

fn msaa_root(hwnd: HWND) -> Option<IAccessible> {
    let mut ptr = std::ptr::null_mut();
    unsafe {
        AccessibleObjectFromWindow(hwnd, OBJID_CLIENT, &IAccessible::IID, &mut ptr).ok()?;
        (!ptr.is_null()).then(|| IAccessible::from_raw(ptr))
    }
}

/// Proces → droga do paska adresu z ostatniego udanego odczytu (pełne szukanie trwa ~1 s).
static MSAA_PATHS: Mutex<Option<HashMap<String, Vec<usize>>>> = Mutex::new(None);

fn msaa_address(hwnd: HWND, process: &str) -> Option<String> {
    let mut remembered = MSAA_PATHS.lock().unwrap().as_ref().and_then(|m| m.get(process).cloned());
    let value = address_bar::address_bar_value(&Msaa, || msaa_root(hwnd), &mut remembered);
    if let (Some(_), Some(path)) = (&value, remembered) {
        MSAA_PATHS.lock().unwrap().get_or_insert_with(HashMap::new).insert(process.to_string(), path);
    }
    value
}

/// Adres z paska adresu przeglądarki w oknie `hwnd` albo `None` (to nie przeglądarka / nie udało się odczytać).
/// Wywoływać w wątku roboczym – odczyt z innego procesu trwa od kilku do kilkuset milisekund.
pub fn read_browser_url(hwnd_value: isize) -> Option<String> {
    if hwnd_value == 0 {
        return None;
    }
    let process = crate::winsys::process_name(crate::winsys::window_pid(hwnd_value));
    let how = locator(&process)?;
    let hwnd = HWND(hwnd_value as *mut _);
    unsafe {
        let initialized = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
        let url = uia_address(hwnd, how).ok().flatten().or_else(|| msaa_address(hwnd, &process));
        if initialized {
            CoUninitialize();
        }
        url
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_browsers() {
        assert!(matches!(locator("msedge.exe"), Some(Locator::ClassName("OmniboxViewViews"))));
        assert!(matches!(locator("firefox.exe"), Some(Locator::AutomationId("urlbar-input"))));
        assert!(locator("notepad.exe").is_none());
        assert!(!is_browser(std::process::id()));
        assert_eq!(read_browser_url(0), None);
    }
}

#[cfg(test)]
mod live {
    /// Odczyt z prawdziwej przeglądarki: `KS_UIA_HWND=<uchwyt> cargo test -p keystead-app -- --ignored live_read`.
    #[test]
    #[ignore]
    fn live_read() {
        let hwnd: isize = std::env::var("KS_UIA_HWND").unwrap().parse().unwrap();
        println!("URL={:?}", super::read_browser_url(hwnd));
        let started = std::time::Instant::now();
        let msaa = super::msaa_address(windows::Win32::Foundation::HWND(hwnd as *mut _), "msedge.exe");
        println!("MSAA={msaa:?} in {:?}", started.elapsed());
    }
}
