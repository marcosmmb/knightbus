//! Account-bound storage. Plaintext is never passed through process arguments.
use knightbus_core::{Error, Result};

#[cfg(target_os = "macos")]
const SERVICE: &str = "io.knightbus.identity";
#[cfg(target_os = "macos")]
const PREFIX: &[u8] = b"KB-Keychain-1:";
#[cfg(windows)]
const PREFIX: &[u8] = b"KB-DPAPI-1:";

#[cfg(target_os = "macos")]
pub(super) fn seal(plain: &[u8]) -> Result<Vec<u8>> {
    use ring::rand::SecureRandom;
    let mut random = [0; knightbus_core::PEER_ID_BYTES];
    ring::rand::SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| Error::Internal)?;
    let account = super::display_fingerprint(knightbus_core::PeerId(random));
    security_framework::passwords::set_generic_password(SERVICE, &account, plain)
        .map_err(|_| Error::Denied)?;
    Ok([PREFIX, account.as_bytes()].concat())
}

#[cfg(target_os = "macos")]
fn account(sealed: &[u8]) -> Result<&str> {
    let account = std::str::from_utf8(sealed.strip_prefix(PREFIX).ok_or(Error::Invalid)?)
        .map_err(|_| Error::Invalid)?;
    super::parse_fingerprint(account)?;
    Ok(account)
}

#[cfg(target_os = "macos")]
pub(super) fn open(sealed: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    security_framework::passwords::generic_password(
        security_framework::passwords::PasswordOptions::new_generic_password(
            SERVICE,
            account(sealed)?,
        ),
    )
    .map(zeroize::Zeroizing::new)
    .map_err(|_| Error::Denied)
}

#[cfg(target_os = "macos")]
pub(super) fn discard(sealed: &[u8]) {
    if let Ok(account) = account(sealed) {
        let _ = security_framework::passwords::delete_generic_password(SERVICE, account);
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // DPAPI owns its initialized output until LocalFree below.
fn crypt(input: &[u8], protect: bool) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use std::ptr;
    use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(input.len()).map_err(|_| Error::Invalid)?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // SAFETY: Input stays live for the synchronous call. DPAPI allocates the
    // output, which is copied into zeroizing ownership and then freed below.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &input,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if ok == 0 {
        return Err(Error::Denied);
    }
    if output.pbData.is_null() {
        return Err(Error::Invalid);
    }
    // SAFETY: Successful DPAPI calls return cbData initialized bytes allocated
    // with LocalAlloc. This is their sole owner, and LocalFree runs exactly once.
    unsafe {
        let bytes = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = zeroize::Zeroizing::new(bytes.to_vec());
        zeroize::Zeroize::zeroize(bytes);
        LocalFree(output.pbData.cast());
        Ok(result)
    }
}
#[cfg(windows)]
pub(super) fn seal(plain: &[u8]) -> Result<Vec<u8>> {
    Ok([PREFIX, crypt(plain, true)?.as_slice()].concat())
}
#[cfg(windows)]
pub(super) fn open(sealed: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    crypt(sealed.strip_prefix(PREFIX).ok_or(Error::Invalid)?, false)
}
#[cfg(windows)]
pub(super) fn discard(_: &[u8]) {}

#[cfg(not(any(windows, target_os = "macos")))]
pub(super) fn seal(_: &[u8]) -> Result<Vec<u8>> {
    Err(Error::Unsupported)
}
#[cfg(not(any(windows, target_os = "macos")))]
pub(super) fn open(_: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    Err(Error::Unsupported)
}
#[cfg(not(any(windows, target_os = "macos")))]
pub(super) fn discard(_: &[u8]) {}

#[cfg(all(test, windows))]
mod tests {
    #[test]
    fn dpapi_round_trip_and_tamper_rejection() {
        let mut sealed = super::seal(b"fixture private material").unwrap();
        assert_eq!(
            super::open(&sealed).unwrap().as_slice(),
            b"fixture private material"
        );
        *sealed.last_mut().unwrap() ^= 1;
        assert!(super::open(&sealed).is_err());
    }
}
