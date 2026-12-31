//! YubiKey jako drugi składnik hasła głównego: challenge-response HMAC-SHA1 przez interfejs OTP (HID).
//!
//! Odpowiednik `core/yubikey.py` (ykman/yubikit) bez zewnętrznych bibliotek: ramka 70 bajtów
//! (dane 64 + slot + CRC16 + wypełnienie) wysyłana raportami funkcji HID po 7 bajtów, odpowiedź
//! odczytywana tak samo i sprawdzana CRC. Na Windows urządzenie otwierane jest bez praw odczytu/zapisu
//! (interfejs klawiatury), co wystarcza do HidD_SetFeature/HidD_GetFeature – tak samo robi ykman.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::keyring::YubiKey;

pub const DEFAULT_SLOT: u8 = 2;
pub const CHALLENGE_BYTES: usize = 32;
pub const TIMEOUT_SECONDS: u64 = 25;
pub const YUBICO_VID: u16 = 0x1050;

const FEATURE_RPT_SIZE: usize = 8;
const FEATURE_RPT_DATA_SIZE: usize = 7;
const SLOT_DATA_SIZE: usize = 64;
const RESP_PENDING_FLAG: u8 = 0x40;
const SLOT_WRITE_FLAG: u8 = 0x80;
const RESP_TIMEOUT_WAIT_FLAG: u8 = 0x20;
const DUMMY_REPORT_WRITE: u8 = 0x8F;
const SEQUENCE_MASK: u8 = 0x1F;
const STATUS_OFFSET_PROG_SEQ: usize = 4;
const STATUS_OFFSET_TOUCH_LOW: usize = 5;
const CRC_OK_RESIDUAL: u16 = 0xF0B8;
const CMD_HMAC_CHALLENGE_1: u8 = 0x30;
const CMD_HMAC_CHALLENGE_2: u8 = 0x38;
const CONFIG1_VALID: u16 = 0x01;
const CONFIG2_VALID: u16 = 0x02;

pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            let j = crc & 1;
            crc >>= 1;
            if j == 1 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

pub fn check_crc(data: &[u8]) -> bool {
    crc16(data) == CRC_OK_RESIDUAL
}

/// Ramka: dane (64) + slot + CRC16 (LE) + 3 bajty zera.
pub fn format_frame(slot_cmd: u8, payload: &[u8; SLOT_DATA_SIZE]) -> [u8; 70] {
    let mut f = [0u8; 70];
    f[..64].copy_from_slice(payload);
    f[64] = slot_cmd;
    f[65..67].copy_from_slice(&crc16(payload).to_le_bytes());
    f
}

/// Wyzwanie dopełnione bajtem różnym od ostatniego (tryb HMAC „krótsze niż 64 bajty”, jak yubikit).
pub fn pad_challenge(challenge: &[u8]) -> Result<[u8; SLOT_DATA_SIZE]> {
    if challenge.len() > SLOT_DATA_SIZE {
        return Err(Error::YubiKeyRequired("Wyzwanie dla YubiKey jest za długie.".into()));
    }
    let fill = if challenge.last() == Some(&0) { 1 } else { 0 };
    let mut out = [fill; SLOT_DATA_SIZE];
    out[..challenge.len()].copy_from_slice(challenge);
    Ok(out)
}

/// Raporty do wysłania (każdy: 7 bajtów danych + 0x80|numer); puste środkowe pomijane.
pub fn frame_reports(frame: &[u8; 70]) -> Vec<[u8; FEATURE_RPT_SIZE]> {
    let mut out = Vec::new();
    for (seq, chunk) in frame.chunks(FEATURE_RPT_DATA_SIZE).enumerate() {
        if seq == 0 || seq == 9 || chunk.iter().any(|&b| b != 0) {
            let mut r = [0u8; FEATURE_RPT_SIZE];
            r[..FEATURE_RPT_DATA_SIZE].copy_from_slice(chunk);
            r[7] = 0x80 | seq as u8;
            out.push(r);
        }
    }
    out
}

fn yk_err(msg: impl Into<String>) -> Error {
    Error::YubiKeyRequired(msg.into())
}

/// Dostęp do raportów funkcji jednego urządzenia (abstrakcja do testów protokołu).
pub trait FeatureDevice {
    fn get_feature(&mut self) -> Result<[u8; FEATURE_RPT_SIZE]>;
    fn set_feature(&mut self, report: &[u8; FEATURE_RPT_SIZE]) -> Result<()>;
}

pub struct KeyInfo {
    pub version: String,
    pub slot1: bool,
    pub slot2: bool,
}

pub fn read_info(dev: &mut dyn FeatureDevice) -> Result<KeyInfo> {
    let r = dev.get_feature()?;
    let touch = u16::from_le_bytes([r[5], r[6]]);
    Ok(KeyInfo { version: format!("{}.{}.{}", r[1], r[2], r[3]), slot1: touch & CONFIG1_VALID != 0, slot2: touch & CONFIG2_VALID != 0 })
}

fn reset_state(dev: &mut dyn FeatureDevice) {
    let mut r = [0u8; FEATURE_RPT_SIZE];
    r[7] = DUMMY_REPORT_WRITE;
    let _ = dev.set_feature(&r);
}

fn await_ready(dev: &mut dyn FeatureDevice) -> Result<()> {
    for _ in 0..20 {
        if dev.get_feature()?[FEATURE_RPT_DATA_SIZE] & SLOT_WRITE_FLAG == 0 {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err(yk_err("YubiKey nie jest gotowy do przyjęcia polecenia."))
}

/// Wysyła polecenie i czeka na odpowiedź (z dotknięciem, jeśli klucz tego wymaga).
pub fn send_and_receive(dev: &mut dyn FeatureDevice, slot_cmd: u8, payload: &[u8; SLOT_DATA_SIZE], timeout: Duration,
                        on_touch: &mut dyn FnMut()) -> Result<Vec<u8>> {
    let frame = format_frame(slot_cmd, payload);
    let prog_seq = dev.get_feature()?[STATUS_OFFSET_PROG_SEQ];
    for r in frame_reports(&frame) {
        await_ready(dev)?;
        dev.set_feature(&r)?;
    }
    let started = Instant::now();
    let mut response = Vec::new();
    let mut seq = 0u8;
    let mut needs_touch = false;
    loop {
        let r = dev.get_feature()?;
        let status = r[FEATURE_RPT_DATA_SIZE];
        if status & RESP_PENDING_FLAG != 0 {
            if seq == status & SEQUENCE_MASK {
                response.extend_from_slice(&r[..FEATURE_RPT_DATA_SIZE]);
                seq += 1;
            } else if status & SEQUENCE_MASK == 0 {
                reset_state(dev);
                return Ok(response);
            }
        } else if status == 0 {
            let next = r[STATUS_OFFSET_PROG_SEQ];
            if !response.is_empty() {
                return Err(yk_err("YubiKey przerwał przesyłanie odpowiedzi."));
            } else if next == prog_seq.wrapping_add(1)
                || (prog_seq > 0 && next == 0 && r[STATUS_OFFSET_TOUCH_LOW] & 0x1F == 0)
            {
                return Ok(r[1..7].to_vec());
            } else if needs_touch {
                return Err(yk_err(format!("Nie dotknięto YubiKey w ciągu {TIMEOUT_SECONDS} s.")));
            } else {
                return Err(yk_err("YubiKey odrzucił polecenie – sprawdź konfigurację slotu (challenge-response)."));
            }
        } else {
            let wait = if status & RESP_TIMEOUT_WAIT_FLAG != 0 {
                if !needs_touch {
                    needs_touch = true;
                    on_touch();
                }
                Duration::from_millis(100)
            } else {
                Duration::from_millis(20)
            };
            std::thread::sleep(wait);
            if started.elapsed() > timeout {
                reset_state(dev);
                return Err(yk_err(format!("Nie dotknięto YubiKey w ciągu {TIMEOUT_SECONDS} s.")));
            }
        }
    }
}

/// HMAC-SHA1 (20 bajtów) z podanego slotu.
pub fn calculate_hmac_sha1(dev: &mut dyn FeatureDevice, slot: u8, challenge: &[u8], on_touch: &mut dyn FnMut()) -> Result<Vec<u8>> {
    let info = read_info(dev)?;
    let configured = if slot == 1 { info.slot1 } else { info.slot2 };
    if !configured {
        return Err(yk_err(format!(
            "Slot {slot} YubiKey nie jest skonfigurowany do trybu challenge-response. \
             Ustaw go w YubiKey Manager (OTP → Long Touch → Challenge-response)."
        )));
    }
    let cmd = if slot == 1 { CMD_HMAC_CHALLENGE_1 } else { CMD_HMAC_CHALLENGE_2 };
    let resp = send_and_receive(dev, cmd, &pad_challenge(challenge)?, Duration::from_secs(TIMEOUT_SECONDS), on_touch)?;
    if resp.len() < 22 || !check_crc(&resp[..22]) {
        return Err(yk_err("YubiKey zwrócił nieprawidłową odpowiedź."));
    }
    Ok(resp[..20].to_vec())
}

// ------------------------------------------------------------------ urządzenia (Windows HID)
#[cfg(windows)]
mod hid {
    use super::*;
    use std::ptr::null_mut;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
    use windows_sys::Win32::Devices::HumanInterfaceDevice::*;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Storage::FileSystem::*;

    pub struct HidDevice(HANDLE);

    impl Drop for HidDevice {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    unsafe impl Send for HidDevice {}

    impl FeatureDevice for HidDevice {
        fn get_feature(&mut self) -> Result<[u8; FEATURE_RPT_SIZE]> {
            let mut buf = [0u8; FEATURE_RPT_SIZE + 1];
            if unsafe { HidD_GetFeature(self.0, buf.as_mut_ptr() as _, buf.len() as u32) } == 0 {
                return Err(yk_err("Nie udało się odczytać YubiKey (odłączony?)."));
            }
            let mut out = [0u8; FEATURE_RPT_SIZE];
            out.copy_from_slice(&buf[1..]);
            Ok(out)
        }

        fn set_feature(&mut self, report: &[u8; FEATURE_RPT_SIZE]) -> Result<()> {
            let mut buf = [0u8; FEATURE_RPT_SIZE + 1];
            buf[1..].copy_from_slice(report);
            if unsafe { HidD_SetFeature(self.0, buf.as_mut_ptr() as _, buf.len() as u32) } == 0 {
                return Err(yk_err("Nie udało się wysłać polecenia do YubiKey."));
            }
            Ok(())
        }
    }

    fn open(path: &[u16]) -> Option<HidDevice> {
        let h = unsafe {
            CreateFileW(path.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, null_mut(), OPEN_EXISTING, 0, null_mut())
        };
        if h == INVALID_HANDLE_VALUE { None } else { Some(HidDevice(h)) }
    }

    /// Interfejsy OTP (strona użycia 1 / użycie 6 – klawiatura) urządzeń Yubico.
    pub fn list_otp_devices() -> Vec<HidDevice> {
        let mut out = Vec::new();
        unsafe {
            let mut guid: GUID = std::mem::zeroed();
            HidD_GetHidGuid(&mut guid);
            let set = SetupDiGetClassDevsW(&guid, null_mut(), null_mut(), DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
            if set == INVALID_HANDLE_VALUE as HDEVINFO {
                return out;
            }
            let mut index = 0;
            loop {
                let mut iface: SP_DEVICE_INTERFACE_DATA = std::mem::zeroed();
                iface.cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
                if SetupDiEnumDeviceInterfaces(set, null_mut(), &guid, index, &mut iface) == 0 {
                    break;
                }
                index += 1;
                let mut needed = 0u32;
                SetupDiGetDeviceInterfaceDetailW(set, &iface, null_mut(), 0, &mut needed, null_mut());
                if needed == 0 {
                    continue;
                }
                let mut buf = vec![0u8; needed as usize + 8];
                let detail = buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
                (*detail).cbSize = std::mem::size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32;
                if SetupDiGetDeviceInterfaceDetailW(set, &iface, detail, needed, null_mut(), null_mut()) == 0 {
                    continue;
                }
                let path_ptr = std::ptr::addr_of!((*detail).DevicePath) as *const u16;
                let mut len = 0;
                while *path_ptr.add(len) != 0 {
                    len += 1;
                }
                let path: Vec<u16> = std::slice::from_raw_parts(path_ptr, len + 1).to_vec();
                let Some(dev) = open(&path) else { continue };
                let mut attrs: HIDD_ATTRIBUTES = std::mem::zeroed();
                attrs.Size = std::mem::size_of::<HIDD_ATTRIBUTES>() as u32;
                if HidD_GetAttributes(dev.0, &mut attrs) == 0 || attrs.VendorID != YUBICO_VID {
                    continue;
                }
                let mut pp: PHIDP_PREPARSED_DATA = 0;
                if HidD_GetPreparsedData(dev.0, &mut pp) == 0 {
                    continue;
                }
                let mut caps: HIDP_CAPS = std::mem::zeroed();
                let ok = HidP_GetCaps(pp, &mut caps) == HIDP_STATUS_SUCCESS;
                HidD_FreePreparsedData(pp);
                if ok && caps.UsagePage == 1 && caps.Usage == 6 {
                    out.push(dev);
                }
            }
            SetupDiDestroyDeviceInfoList(set);
        }
        out
    }
}

#[cfg(windows)]
pub use hid::{list_otp_devices, HidDevice};

#[cfg(not(windows))]
pub fn list_otp_devices() -> Vec<Box<dyn FeatureDevice>> {
    Vec::new()
}

/// Podłączone YubiKey (wersja, skonfigurowane sloty) – do ustawień.
pub fn list_keys() -> Vec<std::result::Result<KeyInfo, String>> {
    list_otp_devices().into_iter().map(|mut d| read_info(&mut d).map_err(|e| e.to_string())).collect()
}

/// Odpowiedź HMAC-SHA1 jedynego podłączonego YubiKey.
pub fn respond(challenge: &[u8], slot: u8, on_touch: &mut dyn FnMut()) -> Result<Vec<u8>> {
    let mut devices = list_otp_devices();
    match devices.len() {
        0 => Err(yk_err("Podłącz YubiKey – ten sejf wymaga go do otwarcia.")),
        1 => calculate_hmac_sha1(&mut devices[0], slot, challenge, on_touch),
        _ => Err(yk_err("Podłączono kilka YubiKey – zostaw podłączony tylko ten, którym zabezpieczono sejf.")),
    }
}

/// Sprzętowy YubiKey z pamięcią odpowiedzi do końca sesji (do zablokowania sejfu): nowa wersja sejfu z
/// innego komputera ma to samo wyzwanie, więc synchronizacja nie prosi o dotknięcie przy każdej zmianie.
pub type ResponseCache = std::sync::Arc<Mutex<HashMap<(Vec<u8>, u8), Vec<u8>>>>;

#[derive(Clone)]
pub struct HardwareYubiKey {
    pub cache: ResponseCache,
    /// Wywoływane (z dowolnego wątku), gdy YubiKey czeka na dotknięcie – aplikacja pokazuje podpowiedź.
    pub on_touch: std::sync::Arc<dyn Fn() + Send + Sync>,
}

impl HardwareYubiKey {
    pub fn new(cache: ResponseCache, on_touch: std::sync::Arc<dyn Fn() + Send + Sync>) -> Self {
        Self { cache, on_touch }
    }
}

impl YubiKey for HardwareYubiKey {
    fn respond(&mut self, challenge: &[u8], slot: u8) -> Result<Vec<u8>> {
        if let Some(r) = self.cache.lock().unwrap().get(&(challenge.to_vec(), slot)) {
            return Ok(r.clone());
        }
        let hook = self.on_touch.clone();
        respond(challenge, slot, &mut || hook())
    }

    fn remember(&mut self, challenge: &[u8], slot: u8, response: &[u8]) {
        self.cache.lock().unwrap().insert((challenge.to_vec(), slot), response.to_vec());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha1::Sha1;

    #[test]
    fn crc_matches_yubikit() {
        // yubikit: calculate_crc(b"123456789") == 0x6F91 (CRC-16/X-25 bez końcowej negacji)
        assert_eq!(crc16(b"123456789"), 0x6F91);
        let data = b"\x01\x02\x03";
        let mut with = data.to_vec();
        with.extend_from_slice(&(!crc16(data)).to_le_bytes());
        assert!(check_crc(&with));
    }

    #[test]
    fn padding_differs_from_last_byte() {
        assert_eq!(pad_challenge(&[5, 0]).unwrap()[2], 1);
        assert_eq!(pad_challenge(&[5, 7]).unwrap()[2], 0);
        assert!(pad_challenge(&[0; 65]).is_err());
    }

    #[test]
    fn frame_skips_empty_middle_reports() {
        let mut payload = [0u8; 64];
        payload[0] = 9;
        let frame = format_frame(0x38, &payload);
        let reports = frame_reports(&frame);
        let seqs: Vec<u8> = reports.iter().map(|r| r[7] & 0x1F).collect();
        assert_eq!(seqs, vec![0, 9]);
        assert!(reports.iter().all(|r| r[7] & 0x80 != 0));
    }

    /// Symulator YubiKey: przyjmuje ramkę, liczy HMAC-SHA1 i oddaje odpowiedź z CRC (po „dotknięciu”).
    struct SimKey {
        secret: Vec<u8>,
        frame: Vec<u8>,
        out: Vec<[u8; 8]>,
        touch_polls: u32,
        prog_seq: u8,
    }

    impl FeatureDevice for SimKey {
        fn get_feature(&mut self) -> Result<[u8; 8]> {
            if self.touch_polls > 0 {
                self.touch_polls -= 1;
                return Ok([0, 0, 0, 0, 0, 0, 0, RESP_TIMEOUT_WAIT_FLAG | 0x01]);
            }
            if !self.out.is_empty() {
                return Ok(self.out.remove(0));
            }
            Ok([0, 5, 4, 3, self.prog_seq, 0x03, 0x00, 0])
        }

        fn set_feature(&mut self, r: &[u8; 8]) -> Result<()> {
            if r[7] == DUMMY_REPORT_WRITE {
                return Ok(());
            }
            let seq = (r[7] & 0x1F) as usize;
            self.frame.resize(70, 0);
            self.frame[seq * 7..seq * 7 + 7].copy_from_slice(&r[..7]);
            if seq == 9 {
                let payload = &self.frame[..64];
                assert_eq!(u16::from_le_bytes([self.frame[65], self.frame[66]]), crc16(payload));
                // tryb „< 64 bajtów”: obcięcie dopełnienia równego ostatniemu bajtowi
                let pad = payload[63];
                let mut n = 64;
                while n > 0 && payload[n - 1] == pad {
                    n -= 1;
                }
                let mut mac = Hmac::<Sha1>::new_from_slice(&self.secret).unwrap();
                mac.update(&payload[..n]);
                let mut resp = mac.finalize().into_bytes().to_vec();
                let crc = !crc16(&resp);
                resp.extend_from_slice(&crc.to_le_bytes());
                resp.resize(28, 0);
                self.out = resp.chunks(7).enumerate().map(|(i, c)| {
                    let mut x = [0u8; 8];
                    x[..7].copy_from_slice(c);
                    x[7] = RESP_PENDING_FLAG | i as u8;
                    x
                }).collect();
                self.out.push([0, 0, 0, 0, 0, 0, 0, RESP_PENDING_FLAG]);
                self.touch_polls = 2;
            }
            Ok(())
        }
    }

    #[test]
    fn hmac_roundtrip_with_touch() {
        let mut key = SimKey { secret: b"tajny-klucz-yubikey".to_vec(), frame: vec![], out: vec![], touch_polls: 0, prog_seq: 3 };
        let challenge = [0xABu8; 32];
        let mut touched = 0;
        let r = calculate_hmac_sha1(&mut key, 2, &challenge, &mut || touched += 1).unwrap();
        let mut mac = Hmac::<Sha1>::new_from_slice(b"tajny-klucz-yubikey").unwrap();
        mac.update(&challenge);
        assert_eq!(r, mac.finalize().into_bytes().to_vec());
        assert_eq!(touched, 1);
    }

    #[test]
    fn unconfigured_slot_is_reported() {
        struct Empty;
        impl FeatureDevice for Empty {
            fn get_feature(&mut self) -> Result<[u8; 8]> {
                Ok([0, 5, 4, 3, 1, 0, 0, 0])
            }
            fn set_feature(&mut self, _r: &[u8; 8]) -> Result<()> {
                Ok(())
            }
        }
        let e = calculate_hmac_sha1(&mut Empty, 2, b"x", &mut || {}).unwrap_err();
        assert!(e.to_string().contains("Slot 2"));
    }
}
