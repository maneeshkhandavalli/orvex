//! A second opinion from the installed antivirus through the Antimalware Scan
//! Interface (AMSI).
//!
//! Any application may hand a buffer to `AmsiScanBuffer`; Windows passes it to
//! whichever antimalware product is registered as the AMSI provider (normally
//! Microsoft Defender). The answer is only "malware or not", with no family
//! name. No elevation is needed.

use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use windows_sys::Win32::System::Antimalware::{
    AMSI_RESULT, AMSI_RESULT_DETECTED, AmsiInitialize, AmsiScanBuffer, HAMSICONTEXT,
};

use crate::platform::AvVerdict;

/// The AMSI context, created once per process. It is kept as an address so it
/// can live in a static; AMSI contexts stay valid until `AmsiUninitialize`,
/// which Orvex never calls. Scans are serialized through the mutex.
static CONTEXT: OnceLock<Option<Mutex<usize>>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn context() -> Option<&'static Mutex<usize>> {
    CONTEXT
        .get_or_init(|| {
            let name = wide("Orvex");
            let mut ctx: HAMSICONTEXT = std::ptr::null_mut();
            // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the
            // call, and `ctx` is a valid out-pointer.
            let hr = unsafe { AmsiInitialize(name.as_ptr(), &mut ctx) };
            if hr < 0 || ctx.is_null() {
                return None;
            }
            Some(Mutex::new(ctx as usize))
        })
        .as_ref()
}

/// Ask the installed antivirus whether `data` is malware. `content_name` is
/// shown in the antivirus's own logs.
pub fn scan(data: &[u8], content_name: &str) -> AvVerdict {
    let Ok(len) = u32::try_from(data.len()) else {
        return AvVerdict::Unavailable;
    };
    let Some(lock) = context() else {
        return AvVerdict::Unavailable;
    };
    let ctx = lock.lock().unwrap();
    let name = wide(content_name);
    let mut result: AMSI_RESULT = 0;
    // SAFETY: the context came from a successful `AmsiInitialize`; `data`,
    // `name` and `result` are valid for the duration of the call; a null
    // session is allowed.
    let hr = unsafe {
        AmsiScanBuffer(
            *ctx as HAMSICONTEXT,
            data.as_ptr() as *const c_void,
            len,
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut result,
        )
    };
    if hr < 0 {
        return AvVerdict::Unavailable;
    }
    // Same test as the AmsiResultIsMalware macro.
    if result >= AMSI_RESULT_DETECTED {
        AvVerdict::Detected
    } else {
        AvVerdict::NotDetected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs a working AMSI provider (Defender on) and shows a Windows
    /// Security detection, so it is not part of the normal test run:
    /// `cargo test -p orvex-core amsi -- --ignored`.
    #[test]
    #[ignore]
    fn eicar_is_detected_and_text_is_not() {
        // Assembled at runtime so the source file itself is not a test file.
        let eicar = [
            r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
            "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        ]
        .concat();
        assert_eq!(scan(eicar.as_bytes(), "eicar.com"), AvVerdict::Detected);
        assert_eq!(
            scan(b"hello from orvex", "hello.txt"),
            AvVerdict::NotDetected
        );
    }
}
