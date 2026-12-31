//! Kanały agenta SSH w Windows – port `OpenSshPipeServer` i `PageantWindow` z `core/ssh_agent.py`.
//!
//! - `\\.\pipe\openssh-ssh-agent` – Windows OpenSSH (ssh, ssh-add, scp, git). Potok przyjmuje tylko bieżące konto
//!   (i SYSTEM) i odrzuca połączenia z sieci.
//! - okno „Pageant” (WM_COPYDATA) – PuTTY, plink, WinSCP, TortoiseGit, FileZilla. Pamięć współdzielona z żądaniem
//!   musi należeć do bieżącego konta (tak sprawdza to sam Pageant).
//!
//! Kanał zajęty przez kogoś innego (usługa „OpenSSH Authentication Agent”, prawdziwy Pageant) jest pomijany.

#![cfg(windows)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use keystead_core::ssh_agent::{SshAgent, FAILURE, MAX_MESSAGE, PAGEANT_COPYDATA_ID, PAGEANT_MAX_MESSAGE};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Authorization::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

pub type Status = Arc<Mutex<&'static str>>; // running | busy | error | stopped

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Uchwyt systemowy przekazywany między wątkami (sam w sobie to tylko liczba).
#[derive(Clone, Copy)]
struct H(isize);
impl H {
    fn of(h: HANDLE) -> Self {
        H(h as isize)
    }
    fn get(self) -> HANDLE {
        self.0 as HANDLE
    }
    fn valid(self) -> bool {
        self.0 != 0 && self.0 != -1
    }
}

// --------------------------------------------------------------------- bieżące konto
fn token_info(class: TOKEN_INFORMATION_CLASS) -> Option<Vec<u64>> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut size = 0u32;
        GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut size);
        let mut buf = vec![0u64; (size as usize).div_ceil(8).max(1)];
        let ok = GetTokenInformation(token, class, buf.as_mut_ptr() as *mut c_void, size, &mut size);
        CloseHandle(token);
        (ok != 0).then_some(buf)
    }
}

/// SID konta (TokenUser) i domyślny właściciel nowych obiektów (TokenOwner – u administratora to grupa Administratorzy).
/// Bufory żyją przez cały czas działania programu, więc wskaźniki SID pozostają ważne.
fn sids() -> Option<&'static (Vec<u64>, Vec<u64>)> {
    static S: OnceLock<Option<(Vec<u64>, Vec<u64>)>> = OnceLock::new();
    S.get_or_init(|| Some((token_info(TokenUser)?, token_info(TokenOwner)?))).as_ref()
}

fn user_sid() -> Option<PSID> {
    sids().map(|(u, _)| unsafe { (*(u.as_ptr() as *const TOKEN_USER)).User.Sid })
}

fn owner_sid() -> Option<PSID> {
    sids().map(|(_, o)| unsafe { (*(o.as_ptr() as *const TOKEN_OWNER)).Owner })
}

fn user_sid_string() -> Option<String> {
    unsafe {
        let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
        if ConvertSidToStringSidW(user_sid()?, &mut text) == 0 {
            return None;
        }
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text as HLOCAL);
        Some(s)
    }
}

fn process_name(pid: u32) -> String {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return String::new();
        }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(h);
        if ok == 0 {
            return String::new();
        }
        let path = String::from_utf16_lossy(&buf[..size as usize]);
        path.rsplit(['\\', '/']).next().unwrap_or("").to_string()
    }
}

// --------------------------------------------------------------------- kanał Windows OpenSSH (nazwany potok)
pub struct PipeServer {
    name: Vec<u16>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    pub status: Status,
}

struct Security {
    sd: PSECURITY_DESCRIPTOR,
    sa: SECURITY_ATTRIBUTES,
}

impl Security {
    fn new() -> Option<Self> {
        // Tylko to konto i SYSTEM
        let sddl = wide(&format!("D:P(A;;GA;;;{})(A;;GA;;;SY)", user_sid_string()?));
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            return None;
        }
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        Some(Security { sd, sa })
    }
    fn create(&self, name: &[u16], first: bool) -> H {
        let mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
        H::of(unsafe { CreateNamedPipeW(name.as_ptr(), mode, PIPE_REJECT_REMOTE_CLIENTS, 255, 65536, 65536, 0, &self.sa) })
    }
}

impl Drop for Security {
    fn drop(&mut self) {
        unsafe { LocalFree(self.sd as HLOCAL) };
    }
}

unsafe impl Send for Security {}

impl PipeServer {
    pub fn start(agent: Arc<SshAgent>, name: &str) -> PipeServer {
        let status: Status = Arc::new(Mutex::new("stopped"));
        let mut server = PipeServer { name: wide(name), stop: Arc::new(AtomicBool::new(false)), thread: None, status: status.clone() };
        let Some(sec) = Security::new() else {
            *status.lock().unwrap() = "error";
            return server;
        };
        let first = sec.create(&server.name, true);
        if !first.valid() {
            let err = unsafe { GetLastError() };
            // 5 / 231: potok już istnieje – usługa „OpenSSH Authentication Agent” albo inny agent
            *status.lock().unwrap() = if err == ERROR_ACCESS_DENIED || err == ERROR_PIPE_BUSY { "busy" } else { "error" };
            return server;
        }
        *status.lock().unwrap() = "running";
        let (stop, name) = (server.stop.clone(), server.name.clone());
        server.thread = Some(std::thread::Builder::new().name("ssh-agent-pipe".into()).spawn(move || serve(sec, name, first, agent, stop, status)).unwrap());
        server
    }

    pub fn status(&self) -> &'static str {
        *self.status.lock().unwrap()
    }

    pub fn stop(&mut self) {
        let Some(thread) = self.thread.take() else { return };
        self.stop.store(true, Ordering::SeqCst);
        // Obudzenie wątku czekającego na połączenie (ConnectNamedPipe blokuje)
        unsafe {
            let h = CreateFileW(self.name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut());
            if H::of(h).valid() {
                CloseHandle(h);
            }
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !thread.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        *self.status.lock().unwrap() = "stopped";
    }
}

fn serve(sec: Security, name: Vec<u16>, mut handle: H, agent: Arc<SshAgent>, stop: Arc<AtomicBool>, status: Status) {
    while !stop.load(Ordering::SeqCst) {
        let ok = unsafe { ConnectNamedPipe(handle.get(), std::ptr::null_mut()) } != 0;
        if !ok && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
            unsafe { CloseHandle(handle.get()) };
            handle = sec.create(&name, false);
            if !handle.valid() {
                break;
            }
            continue;
        }
        if stop.load(Ordering::SeqCst) {
            unsafe {
                DisconnectNamedPipe(handle.get());
                CloseHandle(handle.get());
            }
            handle = H(0);
            break;
        }
        let (a, s) = (agent.clone(), stop.clone());
        let _ = std::thread::Builder::new().name("ssh-agent-client".into()).spawn(move || client(handle, a, s));
        handle = sec.create(&name, false);
        if !handle.valid() {
            break;
        }
    }
    if handle.valid() {
        unsafe { CloseHandle(handle.get()) };
    }
    *status.lock().unwrap() = "stopped";
}

fn read_exact(h: H, n: usize) -> Option<Vec<u8>> {
    let mut out = vec![0u8; n];
    let mut done = 0;
    while done < n {
        let mut got = 0u32;
        let chunk = (n - done).min(65536) as u32;
        let ok = unsafe { ReadFile(h.get(), out[done..].as_mut_ptr(), chunk, &mut got, std::ptr::null_mut()) } != 0;
        if !ok || got == 0 {
            return None;
        }
        done += got as usize;
    }
    Some(out)
}

fn client(h: H, agent: Arc<SshAgent>, stop: Arc<AtomicBool>) {
    let mut pid = 0u32;
    let name = if unsafe { GetNamedPipeClientProcessId(h.get(), &mut pid) } != 0 { process_name(pid) } else { String::new() };
    while !stop.load(Ordering::SeqCst) {
        let Some(head) = read_exact(h, 4) else { break };
        let len = u32::from_be_bytes(head.try_into().unwrap()) as usize;
        if len == 0 || len > MAX_MESSAGE {
            break;
        }
        let Some(body) = read_exact(h, len) else { break };
        let reply = agent.handle(&body, &name);
        let data = [(reply.len() as u32).to_be_bytes().to_vec(), reply].concat();
        let mut written = 0u32;
        if unsafe { WriteFile(h.get(), data.as_ptr(), data.len() as u32, &mut written, std::ptr::null_mut()) } == 0 {
            break;
        }
    }
    unsafe {
        FlushFileBuffers(h.get());
        DisconnectNamedPipe(h.get());
        CloseHandle(h.get());
    }
}

// --------------------------------------------------------------------- kanał Pageant (okno + WM_COPYDATA)
pub struct PageantWindow {
    hwnd: Arc<Mutex<H>>,
    pub status: Status,
}

impl PageantWindow {
    pub fn start(agent: Arc<SshAgent>, class: &str) -> PageantWindow {
        let status: Status = Arc::new(Mutex::new("stopped"));
        let hwnd = Arc::new(Mutex::new(H(0)));
        let window = PageantWindow { hwnd: hwnd.clone(), status: status.clone() };
        let class_w = wide(class);
        if !unsafe { FindWindowW(class_w.as_ptr(), class_w.as_ptr()) }.is_null() {
            *status.lock().unwrap() = "busy"; // działa już Pageant (albo inny agent udający Pageanta)
            return window;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let _ = std::thread::Builder::new().name("ssh-agent-pageant".into()).spawn(move || run_window(class_w, agent, status, hwnd, tx));
        let _ = rx.recv_timeout(Duration::from_secs(5));
        window
    }

    pub fn status(&self) -> &'static str {
        *self.status.lock().unwrap()
    }

    pub fn stop(&mut self) {
        let h = std::mem::replace(&mut *self.hwnd.lock().unwrap(), H(0));
        if !h.valid() {
            return;
        }
        unsafe { PostMessageW(h.get() as HWND, WM_CLOSE, 0, 0) };
        for _ in 0..50 {
            if self.status() != "running" {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn run_window(class: Vec<u16>, agent: Arc<SshAgent>, status: Status, hwnd_out: Arc<Mutex<H>>, ready: std::sync::mpsc::Sender<()>) {
    unsafe {
        let instance = GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: instance,
            hIcon: std::ptr::null_mut(),
            hCursor: std::ptr::null_mut(),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
        };
        if RegisterClassW(&wc) == 0 {
            *status.lock().unwrap() = "error";
            let _ = ready.send(());
            return;
        }
        // Zwykłe (nigdy nie pokazywane) okno: klienci szukają go przez FindWindow, który pomija okna HWND_MESSAGE
        let hwnd = CreateWindowExW(0, class.as_ptr(), class.as_ptr(), 0, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), instance, std::ptr::null());
        if hwnd.is_null() {
            *status.lock().unwrap() = "error";
            UnregisterClassW(class.as_ptr(), instance);
            let _ = ready.send(());
            return;
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Arc::into_raw(agent) as isize);
        *hwnd_out.lock().unwrap() = H(hwnd as isize);
        *status.lock().unwrap() = "running";
        let _ = ready.send(());
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        UnregisterClassW(class.as_ptr(), instance);
        *status.lock().unwrap() = "stopped";
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_COPYDATA => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const SshAgent;
            if ptr.is_null() {
                return 0;
            }
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| copydata(&*ptr, lparam))).unwrap_or(0)
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            let ptr = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) as *const SshAgent;
            if !ptr.is_null() {
                drop(Arc::from_raw(ptr));
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn copydata(agent: &SshAgent, lparam: LPARAM) -> LRESULT {
    let cds = &*(lparam as *const COPYDATASTRUCT);
    if cds.dwData != PAGEANT_COPYDATA_ID || cds.lpData.is_null() || cds.cbData == 0 || cds.cbData > 256 {
        return 0;
    }
    let raw = std::slice::from_raw_parts(cds.lpData as *const u8, cds.cbData as usize);
    let name: Vec<u8> = raw.iter().copied().take_while(|&b| b != 0).chain(std::iter::once(0)).collect();
    let mapping = OpenFileMappingA(FILE_MAP_WRITE | READ_CONTROL, 0, name.as_ptr()); // READ_CONTROL: właściciel
    if mapping.is_null() {
        return 0;
    }
    let result = (|| {
        // Pamięć musi należeć do tego samego konta – inaczej inny użytkownik komputera mógłby prosić o podpisy
        let mut owner: PSID = std::ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if GetSecurityInfo(mapping, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd) != 0 {
            return 0;
        }
        // Jak w Pageancie z PuTTY: konto użytkownika albo domyślny właściciel obiektów tego procesu
        let same = user_sid().is_some_and(|s| EqualSid(owner, s) != 0) || owner_sid().is_some_and(|s| EqualSid(owner, s) != 0);
        LocalFree(sd as HLOCAL);
        if !same {
            return 0;
        }
        let view = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0);
        if view.Value.is_null() {
            return 0;
        }
        let out = (|| {
            let mut info: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            VirtualQuery(view.Value, &mut info, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
            let size = info.RegionSize.min(PAGEANT_MAX_MESSAGE);
            if size < 5 {
                return 0;
            }
            let base = view.Value as *mut u8;
            let len = u32::from_be_bytes(std::slice::from_raw_parts(base, 4).try_into().unwrap()) as usize;
            if len == 0 || 4 + len > size {
                return 0;
            }
            let request = std::slice::from_raw_parts(base.add(4), len).to_vec();
            let mut reply = agent.handle(&request, "PuTTY/Pageant");
            if 4 + reply.len() > size {
                reply = FAILURE.to_vec();
            }
            let data = [(reply.len() as u32).to_be_bytes().to_vec(), reply].concat();
            std::ptr::copy_nonoverlapping(data.as_ptr(), base, data.len());
            1
        })();
        UnmapViewOfFile(view);
        out
    })();
    CloseHandle(mapping);
    result
}

/// Żądanie do okna Pageanta tak, jak wysyła je PuTTY (testy i diagnostyka).
#[cfg(test)]
pub fn pageant_request(message: &[u8], class: &str) -> Option<Vec<u8>> {
    unsafe {
        let class_w = wide(class);
        let hwnd = FindWindowW(class_w.as_ptr(), class_w.as_ptr());
        if hwnd.is_null() {
            return None;
        }
        let name = format!("PageantRequest{:08x}\0", std::process::id() ^ rand_tag());
        let mapping = CreateFileMappingA(INVALID_HANDLE_VALUE, std::ptr::null(), PAGE_READWRITE, 0, PAGEANT_MAX_MESSAGE as u32, name.as_ptr());
        if mapping.is_null() {
            return None;
        }
        let view = MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0);
        let base = view.Value as *mut u8;
        let data = [(message.len() as u32).to_be_bytes().to_vec(), message.to_vec()].concat();
        std::ptr::copy_nonoverlapping(data.as_ptr(), base, data.len());
        let cds = COPYDATASTRUCT { dwData: PAGEANT_COPYDATA_ID, cbData: name.len() as u32, lpData: name.as_ptr() as *mut c_void };
        let ok = SendMessageW(hwnd, WM_COPYDATA, 0, &cds as *const _ as LPARAM) != 0;
        let out = ok.then(|| {
            let len = u32::from_be_bytes(std::slice::from_raw_parts(base, 4).try_into().unwrap()) as usize;
            std::slice::from_raw_parts(base.add(4), len).to_vec()
        });
        UnmapViewOfFile(view);
        CloseHandle(mapping);
        out
    }
}

#[cfg(test)]
fn rand_tag() -> u32 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos()
}

#[cfg(test)]
mod tests {
    use super::*;
    use keystead_core::ssh_agent::{SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENT_IDENTITIES_ANSWER};
    use keystead_core::ssh_keys::{generate_ed25519, load_key, AgentKey, Reader};

    fn agent(key: Arc<AgentKey>, used: Arc<Mutex<Vec<String>>>) -> Arc<SshAgent> {
        Arc::new(SshAgent::new(
            Box::new(move || vec![key.clone()]),
            Box::new(move |_k, client| {
                used.lock().unwrap().push(client.to_string());
                true
            }),
        ))
    }

    fn names() -> (String, String) {
        let tag = format!("{}-{}", std::process::id(), rand_tag());
        (format!(r"\\.\pipe\keystead-test-agent-{tag}"), format!("KeySteadTestPageant-{tag}"))
    }

    /// Prawdziwe ssh-add i ssh-keygen z Windows OpenSSH przez potok o nazwie testowej (nie zajmuje kanału systemowego).
    #[test]
    fn pipe_serves_real_ssh_add_and_signs_for_ssh_keygen() {
        let ssh_add = r"C:\Windows\System32\OpenSSH\ssh-add.exe";
        if !std::path::Path::new(ssh_add).exists() {
            return;
        }
        let (pipe, _) = names();
        let key = Arc::new(load_key(&generate_ed25519("test@keystead"), "", "").unwrap());
        let used = Arc::new(Mutex::new(Vec::new()));
        let mut server = PipeServer::start(agent(key.clone(), used.clone()), &pipe);
        assert_eq!(server.status(), "running");
        let mut second = PipeServer::start(agent(key.clone(), used.clone()), &pipe);
        assert_eq!(second.status(), "busy"); // drugi agent nie przejmuje kanału
        second.stop();

        let listed = std::process::Command::new(ssh_add).arg("-l").env("SSH_AUTH_SOCK", &pipe).output().unwrap();
        let out = String::from_utf8_lossy(&listed.stdout);
        assert!(out.contains(&key.fingerprint()), "{out} {}", String::from_utf8_lossy(&listed.stderr));

        let dir = std::env::temp_dir().join(format!("ks-agent-test-{}", rand_tag()));
        std::fs::create_dir_all(&dir).unwrap();
        let (data, pubf) = (dir.join("dane.txt"), dir.join("klucz.pub"));
        std::fs::write(&data, b"podpisz mnie").unwrap();
        std::fs::write(&pubf, key.public_line()).unwrap();
        let keygen = r"C:\Windows\System32\OpenSSH\ssh-keygen.exe";
        let signed = std::process::Command::new(keygen).args(["-Y", "sign", "-n", "file", "-f"]).arg(&pubf).arg(&data)
            .env("SSH_AUTH_SOCK", &pipe).output().unwrap();
        assert!(signed.status.success(), "{}", String::from_utf8_lossy(&signed.stderr));
        let allowed = dir.join("allowed");
        std::fs::write(&allowed, format!("tester {}", key.public_line())).unwrap();
        let verified = std::process::Command::new(keygen).args(["-Y", "verify", "-n", "file", "-I", "tester", "-f"]).arg(&allowed)
            .arg("-s").arg(dir.join("dane.txt.sig")).stdin(std::fs::File::open(&data).unwrap()).output().unwrap();
        assert!(verified.status.success(), "{}", String::from_utf8_lossy(&verified.stderr));
        assert_eq!(*used.lock().unwrap(), vec!["ssh-keygen.exe".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);

        server.stop();
        assert_eq!(server.status(), "stopped");
        let after = std::process::Command::new(ssh_add).arg("-l").env("SSH_AUTH_SOCK", &pipe).output().unwrap();
        assert!(!after.status.success()); // po zatrzymaniu agenta nie ma
    }

    #[test]
    fn pageant_window_answers_and_second_is_busy() {
        let (_, class) = names();
        let key = Arc::new(load_key(&generate_ed25519("test"), "", "").unwrap());
        let used = Arc::new(Mutex::new(Vec::new()));
        let mut window = PageantWindow::start(agent(key.clone(), used.clone()), &class);
        assert_eq!(window.status(), "running");
        let mut second = PageantWindow::start(agent(key.clone(), used), &class);
        assert_eq!(second.status(), "busy");
        second.stop();
        let reply = pageant_request(&[SSH_AGENTC_REQUEST_IDENTITIES], &class).unwrap();
        assert_eq!(reply[0], SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(Reader::new(&reply[1..]).u32().unwrap(), 1);
        window.stop();
        assert_eq!(window.status(), "stopped");
        assert!(pageant_request(&[SSH_AGENTC_REQUEST_IDENTITIES], &class).is_none());
    }
}
