// upki: PKI helpers for the p11-kit trust module, written in Rust.
//
// This crate is built by cargo (invoked from meson.build in this
// directory) as a C-ABI static library (crate type "staticlib") and
// linked into the p11-kit-trust module (libtrust.so).
//
// Functions exported to C must:
//
//  - be declared "pub extern \"C\"" and annotated with #[no_mangle],
//  - only use C-compatible types at the boundary.
//
// The C header for this interface (upki-glue.h) is generated from this
// file by cbindgen; see meson.build and cbindgen.toml in this directory.

#![allow(non_camel_case_types)]

use std::ffi::CStr;
use std::os::raw::c_char;
use std::panic::catch_unwind;
use std::path::Path;
use std::slice;

use sha2::{Digest, Sha256};

use upki;
use upki::revocation::{
    CertSerial, CtTimestamp, IssuerSpkiHash, RevocationCheckInput, RevocationStatus, Store,
};

/// Result type for upki C API functions.
///
/// Values 0-15 indicate success (with specific status information).
/// Values 16 and above indicate errors.
///
/// The values are kept identical to the corresponding values of the
/// `upki_result` enum in the C API of the upstream upki crate, so C
/// callers can interpret results from either library in the same way.
/// Only the values this crate can produce are listed; upstream defines
/// more.
#[non_exhaustive]
#[repr(C)]
#[derive(Clone, Copy)]
pub enum upki_result {
    /// Operation succeeded.
    UPKI_OK = 0,
    /// The certificate is not covered by the revocation data.
    UPKI_REVOCATION_NOT_COVERED = 1,
    /// The certificate has been revoked.
    UPKI_REVOCATION_REVOKED = 2,
    /// The certificate is not revoked.
    UPKI_REVOCATION_NOT_REVOKED = 3,

    /// A null pointer was passed where a valid pointer was required.
    UPKI_ERR_NULL_POINTER = 16,
    /// The config path is not valid UTF-8.
    UPKI_ERR_CONFIG_PATH = 17,
    /// An unknown error variant was added to the library.
    UPKI_ERR_UNKNOWN = 18,
    /// An unexpected panic occurred in the library.
    UPKI_ERR_PANICKED = 19,

    // Errors from upki::Error
    /// Failed to decode configuration file.
    UPKI_ERR_CONFIG_DECODE = 32,
    /// Failed to read configuration file.
    UPKI_ERR_CONFIG_READ = 33,
    /// No cache directory could be found.
    UPKI_ERR_NO_CACHE_DIR = 34,
    /// No configuration directory could be found.
    UPKI_ERR_NO_CONFIG_DIR = 35,
    /// The user's home directory could not be determined.
    UPKI_ERR_NO_HOME_DIR = 36,

    // Errors from upki::revocation::Error
    /// Failed to decode a file.
    UPKI_ERR_REVOCATION_FILE_DECODE = 64,
    /// Failed to read a file.
    UPKI_ERR_REVOCATION_FILE_READ = 65,
    /// Failed to decode the index file.
    UPKI_ERR_REVOCATION_INDEX_DECODE = 75,
    /// No revocation data is present in the cache.
    UPKI_ERR_REVOCATION_NO_DATA = 76,
}

impl From<upki::Error> for upki_result {
    fn from(err: upki::Error) -> Self {
        use upki::revocation::Error as RevocationError;

        match err {
            upki::Error::ConfigError { .. } => Self::UPKI_ERR_CONFIG_DECODE,
            upki::Error::FileRead { .. } => Self::UPKI_ERR_CONFIG_READ,
            upki::Error::NoCacheDirectoryFound => Self::UPKI_ERR_NO_CACHE_DIR,
            upki::Error::NoConfigDirectoryFound => Self::UPKI_ERR_NO_CONFIG_DIR,
            upki::Error::NoValidHomeDirectory => Self::UPKI_ERR_NO_HOME_DIR,
            upki::Error::Revocation(err) => match err {
                RevocationError::FileDecode { .. } => Self::UPKI_ERR_REVOCATION_FILE_DECODE,
                RevocationError::FileRead { .. } => Self::UPKI_ERR_REVOCATION_FILE_READ,
                RevocationError::IndexDecode(_) => Self::UPKI_ERR_REVOCATION_INDEX_DECODE,
                RevocationError::NoData { .. } => Self::UPKI_ERR_REVOCATION_NO_DATA,
                // Variants that arise only while parsing certificates or
                // text-encoded values (which this low-level interface does
                // not do), and any variants added in newer versions.
                _ => Self::UPKI_ERR_UNKNOWN,
            },
            // Any variants added in newer versions of upki.
            _ => Self::UPKI_ERR_UNKNOWN,
        }
    }
}

/// Opaque type representing a `upki::Config`.
pub struct upki_config(upki::Config);

/// Create a new `upki_config` by loading it from the file at `path`.
///
/// If `path` is `NULL`, the file is found by searching for a configuration
/// file in a series of places (depending on the platform.)  This is
/// exposed by the `upki` command-line tool: run `upki show-config-path`
/// to see where the current configuration file is being found.
///
/// On success, writes the config pointer to `out` and returns `UPKI_OK`.
/// The caller is responsible for freeing the config with
/// `upki_config_free`.
///
/// # Safety
///
/// - `out` must be a pointer to writable, properly-aligned storage for a
///   pointer.  Returns `UPKI_ERR_NULL_POINTER` if `out` is `NULL`.
/// - `path` must be a valid pointer to a null-terminated UTF-8 string, or
///   `NULL`.
#[no_mangle]
pub unsafe extern "C" fn upki_config_new(
    path: *const c_char,
    out: *mut *mut upki_config,
) -> upki_result {
    catch_unwind(|| {
        if out.is_null() {
            return upki_result::UPKI_ERR_NULL_POINTER;
        }

        let path = match path.is_null() {
            true => match upki::ConfigPath::new(None) {
                Ok(path) => path,
                Err(e) => return e.into(),
            },
            false => {
                let path = unsafe { CStr::from_ptr(path) };
                let Ok(path) = path.to_str() else {
                    return upki_result::UPKI_ERR_CONFIG_PATH;
                };
                upki::ConfigPath::Specified(Path::new(path).to_owned())
            }
        };

        match upki::Config::from_file_or_user_default(&path) {
            Ok(config) => {
                unsafe { *out = Box::into_raw(Box::new(upki_config(config))) };
                upki_result::UPKI_OK
            }
            Err(err) => err.into(),
        }
    })
    .unwrap_or(upki_result::UPKI_ERR_PANICKED)
}

/// Free a `upki_config` created by `upki_config_new`.
///
/// # Safety
///
/// `config` must be a valid pointer returned by `upki_config_new`,
/// or null (in which case this is a no-op).
#[no_mangle]
pub unsafe extern "C" fn upki_config_free(config: *mut upki_config) {
    if !config.is_null() {
        drop(unsafe { Box::from_raw(config) });
    }
}

/// A Certificate Transparency issuance timestamp, from one SCT embedded in
/// the end-entity certificate.
///
/// This is the C-compatible counterpart of
/// `upki::revocation::CtTimestamp`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct upki_ct_timestamp {
    /// The 32-byte CT log ID, as computed by the log operator.  Opaque to
    /// upki: copied verbatim into the revocation check.
    pub log_id: [u8; 32],
    /// The SCT timestamp, in milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
}

/// Check the revocation status of a certificate, from its constituent
/// parts.
///
/// This is a lower-level alternative to `upki_check_revocation()` in the
/// C API of the upstream upki crate, which parses a chain of DER
/// certificates to derive its inputs.  Here the caller supplies the parts
/// directly, so no certificate parsing or issuer-chain matching happens
/// on the upki side:
///
/// - `serial`/`serial_len` is the end-entity certificate's serial number:
///   the big-endian contents octets of the DER-encoded `serialNumber`
///   INTEGER (without tag and length octets).
///
/// - `issuer_spki`/`issuer_spki_len` is the issuing certificate's
///   SubjectPublicKeyInfo: the complete DER encoding including tag and
///   length octets, exactly as it appears in the issuing certificate.
///   It is hashed with SHA-256 to derive the issuer key used by the
///   revocation data.
///
/// - `ct_timestamps`/`ct_timestamps_len` are the CT log IDs and inclusion
///   timestamps of the SCTs embedded in the end-entity certificate.  The
///   array may be `NULL` when `ct_timestamps_len` is zero, in which case
///   the certificate is reported as not covered by the revocation data.
///
/// Note this interface only determines the revocation status of the
/// end-entity certificate.  It does **not** check any of the certificates
/// for validity: it assumes the caller has done any required checks before
/// calling this interface (path building, naming validation, expiry
/// checking, etc.).
///
/// Returns a `upki_result` indicating success (with revocation status) or
/// an error.
///
/// # Safety
///
/// - `config` must be a valid pointer returned by `upki_config_new`.
/// - `serial` must be a valid pointer to at least one byte.
/// - `issuer_spki` must be a valid pointer to at least one byte.
/// - `ct_timestamps` must be a valid pointer to `ct_timestamps_len`
///   `upki_ct_timestamp` values, or `NULL` if `ct_timestamps_len` is zero.
#[no_mangle]
pub unsafe extern "C" fn upki_check_revocation(
    config: *const upki_config,
    serial: *const u8,
    serial_len: usize,
    issuer_spki: *const u8,
    issuer_spki_len: usize,
    ct_timestamps: *const upki_ct_timestamp,
    ct_timestamps_len: usize,
) -> upki_result {
    catch_unwind(|| {
        if config.is_null() {
            return upki_result::UPKI_ERR_NULL_POINTER;
        }

        if serial.is_null() || serial_len == 0 || issuer_spki.is_null() || issuer_spki_len == 0 {
            return upki_result::UPKI_ERR_NULL_POINTER;
        }

        if ct_timestamps.is_null() && ct_timestamps_len > 0 {
            return upki_result::UPKI_ERR_NULL_POINTER;
        }

        let config = unsafe { &(*config).0 };
        let serial = unsafe { slice::from_raw_parts(serial, serial_len) };
        let issuer_spki = unsafe { slice::from_raw_parts(issuer_spki, issuer_spki_len) };
        let ct_timestamps: &[upki_ct_timestamp] = match ct_timestamps.is_null() {
            true => &[],
            false => unsafe { slice::from_raw_parts(ct_timestamps, ct_timestamps_len) },
        };

        // The revocation data is keyed by the SHA-256 hash of the issuer's
        // SubjectPublicKeyInfo.  upstream upki computes this internally,
        // with its own SHA-256 implementation which is not public API;
        // from raw SPKI bytes we compute it here instead.  This matches
        // RevocationCheckInput::from_certificates(): SHA-256 over the
        // complete DER-encoded SPKI.
        let mut issuer_spki_hash = [0u8; 32];
        issuer_spki_hash.copy_from_slice(&Sha256::digest(issuer_spki));

        let input = RevocationCheckInput::new(
            CertSerial(serial.to_vec()),
            IssuerSpkiHash(issuer_spki_hash),
            ct_timestamps
                .iter()
                .map(|ts| CtTimestamp {
                    log_id: ts.log_id,
                    timestamp: ts.timestamp_ms,
                })
                .collect(),
        );

        let store = Store::from_config(config);
        match store.check(&input) {
            Ok(RevocationStatus::NotCoveredByRevocationData) => {
                upki_result::UPKI_REVOCATION_NOT_COVERED
            }
            Ok(RevocationStatus::CertainlyRevoked) => upki_result::UPKI_REVOCATION_REVOKED,
            Ok(RevocationStatus::NotRevoked) => upki_result::UPKI_REVOCATION_NOT_REVOKED,
            Err(err) => upki::Error::from(err).into(),
        }
    })
    .unwrap_or(upki_result::UPKI_ERR_PANICKED)
}
