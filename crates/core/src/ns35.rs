//! Pure-Rust `GuliKit` Switch 2 Dock (`NS35`) USB EP0 control-transfer flashing protocol.
//!
//! All wire traffic uses vendor-specific, device-recipient EP0 control transfers with no
//! interface claim, bulk pipe, or HID report. See the reverse-engineered specification
//! for `NS35_Firmware_Auto-Updater1.40.zip`.
//!
//! Critical protocol safety invariants:
//! - Send **only** the 128 KiB main app slice (`file[0x1C000..0x3C000]`), never the full
//!   245,760-byte image.
//! - **Never retry, skip, or reorder a single 32-byte chunk.** The device ignores `wIndex`
//!   and advances an internal flash address counter per accepted chunk. On any chunk error
//!   or short transfer, abort immediately; recovery must restart from session init.
//! - Always hard-code partition 4 (`SELECT_AND_ERASE` `wValue = 0x0400`).
//! - Only ever send the exact restart form of `IN 0x11` (`C0 11 1000 0008`); `IN 0x11` is
//!   otherwise an arbitrary register write on the device.

use serde::{Deserialize, Serialize};
use std::{
    fmt,
    time::{Duration, Instant},
};

/// Generic ASL normal-mode `(VID, PID)` reported by NS35 app firmware.
///
/// Not unique proof of a `GuliKit` NS35; require explicit user confirmation before flashing.
pub const NS35_NORMAL_VID_PID: (u16, u16) = (0x343c, 0x0000);

/// Generic ASL bootloader `(VID, PID)` reported by NS35 bootloader firmware.
///
/// Not unique proof of a `GuliKit` NS35; require explicit user confirmation before flashing.
pub const NS35_BOOTLOADER_VID_PID: (u16, u16) = (0x1f29, 0x0000);

/// Exact size of the full NS35 firmware binary (`0x3C000` bytes).
pub const FULL_IMAGE_SIZE: usize = 245_760;

/// Start offset of the main app slice inside the full firmware image.
pub const APP_SLICE_OFFSET: usize = 0x1C000;

/// Exact size of the flashed main app slice (128 KiB).
pub const APP_SLICE_LEN: usize = 0x20000;

/// Size of each sequential `WRITE_CHUNK` payload transfer.
pub const CHUNK_SIZE: usize = 32;

/// Total number of 32-byte chunks in the main app slice.
pub const CHUNK_COUNT: usize = APP_SLICE_LEN / CHUNK_SIZE;

/// Threshold on `(b[1] << 8) | b[2]` at which `PREPARE` and `START_SESSION` swap order.
pub const BOOTLOADER_ORDER_SWAP_THRESHOLD: u16 = 0x1009;

/// Start offset of the base version triplet (`00 7E 00` for V00.00.7E.10) inside the app slice.
pub const BASE_VERSION_SLICE_OFFSET: usize = 0x1F000;

/// `ver3c1` base offset from `config.ini` inside the app slice.
pub const RELEASE_VERSION_VER3C1: usize = 0x1F668;

/// Offsets of the three release version bytes (`b1`, `b2`, `b3`) inside the app slice.
pub const RELEASE_VERSION_SLICE_OFFSETS: [usize; 3] = [
    RELEASE_VERSION_VER3C1 + 1,
    RELEASE_VERSION_VER3C1 + 5,
    RELEASE_VERSION_VER3C1 + 9,
];

/// Offsets of the three release version bytes (`b1`, `b2`, `b3`) inside the full firmware image.
pub const RELEASE_VERSION_FILE_OFFSETS: [usize; 3] = [
    APP_SLICE_OFFSET + RELEASE_VERSION_SLICE_OFFSETS[0],
    APP_SLICE_OFFSET + RELEASE_VERSION_SLICE_OFFSETS[1],
    APP_SLICE_OFFSET + RELEASE_VERSION_SLICE_OFFSETS[2],
];

/// Start offset (inside the app slice) covered by the last-sector CRC-32/JAMCRC trailer.
pub const TRAILER_CRC_START: usize = 0x1F000;

/// Exclusive end offset (inside the app slice) covered by the last-sector CRC-32/JAMCRC trailer.
pub const TRAILER_CRC_END: usize = 0x1FFFC;

/// Offset (inside the app slice) of the 4-byte little-endian CRC-32/JAMCRC trailer.
pub const TRAILER_OFFSET: usize = 0x1FFFC;

/// Delay required after `SELECT_AND_ERASE` before writing chunks.
pub const ERASE_WAIT: Duration = Duration::from_millis(1000);

/// Delay required after writing the final chunk before sending `RESTART`.
pub const POST_WRITE_WAIT: Duration = Duration::from_millis(1500);

/// Maximum duration to poll `READ_VERSION` after `RESTART`.
pub const VERIFY_POLL_TIMEOUT: Duration = Duration::from_secs(20);

/// Interval between post-restart `READ_VERSION` polling attempts.
pub const VERIFY_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Recommended per-transfer EP0 control timeout (gives headroom over vendor's 1 s default).
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);

/// Eight-byte zero payload sent with `PREPARE`, `START_SESSION`, and `SELECT_AND_ERASE`.
pub const ZERO_PAYLOAD: [u8; 8] = [0; 8];

/// Exact EP0 vendor control transfer setup packet descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ep0Request {
    pub request_type: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
}

/// Step 1: read register page 1 registers `0xC0..=0xC7` (`C0 12 0001 00C0`, IN 8).
pub const READ_VERSION: Ep0Request = Ep0Request {
    request_type: 0xC0,
    request: 0x12,
    value: 0x0001,
    index: 0x00C0,
    length: 8,
};

/// Step 2a (normal order): prepare command (`40 12 FFFF 0001`, OUT 8 zeros).
pub const PREPARE: Ep0Request = Ep0Request {
    request_type: 0x40,
    request: 0x12,
    value: 0xFFFF,
    index: 0x0001,
    length: 8,
};

/// Step 2b (normal order): start update session with `length - 1 = 0x1FFFF` (`40 20 FFFF 0001`, OUT 8 zeros).
pub const START_SESSION: Ep0Request = Ep0Request {
    request_type: 0x40,
    request: 0x20,
    value: 0xFFFF,
    index: 0x0001,
    length: 8,
};

/// Step 3: select partition 4 and begin unprotect + erase (`40 13 0400 0000`, OUT 8 zeros).
pub const SELECT_AND_ERASE: Ep0Request = Ep0Request {
    request_type: 0x40,
    request: 0x13,
    value: 0x0400,
    index: 0x0000,
    length: 8,
};

/// Step 5: `bmRequestType` for sequential 32-byte chunk writes.
pub const WRITE_CHUNK_REQUEST_TYPE: u8 = 0x40;

/// Step 5: `bRequest` for sequential 32-byte chunk writes.
pub const WRITE_CHUNK_REQUEST: u8 = 0x11;

/// Step 5: `wValue` for sequential 32-byte chunk writes.
pub const WRITE_CHUNK_VALUE: u16 = 0x0000;

/// Step 7: restart device (`C0 11 1000 0008`, IN 8). Do not alter `wValue` or `wIndex`.
pub const RESTART: Ep0Request = Ep0Request {
    request_type: 0xC0,
    request: 0x11,
    value: 0x1000,
    index: 0x0008,
    length: 8,
};

/// Build the EP0 setup packet for writing one 32-byte chunk at `offset`.
///
/// The vendor updater passes `offset` in `wIndex` as `c_uint16`, wrapping offsets at or
/// above `0x10000` back to `0x0000` (last chunk `wIndex` is `0xFFE0`).
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub const fn write_chunk_request(offset: usize) -> Ep0Request {
    Ep0Request {
        request_type: WRITE_CHUNK_REQUEST_TYPE,
        request: WRITE_CHUNK_REQUEST,
        value: WRITE_CHUNK_VALUE,
        index: (offset & 0xFFFF) as u16,
        length: CHUNK_SIZE as u16,
    }
}

/// Three-byte big-endian NS35 firmware version (`b[1..=3]` from `READ_VERSION`).
///
/// Byte `0` of the 8-byte `READ_VERSION` response is a counter and is ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ns35Version {
    /// Big-endian version bytes `[b1, b2, b3]`.
    pub bytes: [u8; 3],
}

impl Ns35Version {
    /// Release version encoded in `NS35_V00.00.7E.10.bin`.
    pub const V00_00_7E_10: Self = Self::new(0x00, 0x7E, 0x10);

    /// Construct a version from its three big-endian bytes `[b1, b2, b3]`.
    #[must_use]
    pub const fn new(b1: u8, b2: u8, b3: u8) -> Self {
        Self {
            bytes: [b1, b2, b3],
        }
    }

    /// Parse the 8-byte `READ_VERSION` response, ignoring counter byte `response[0]`.
    #[must_use]
    pub const fn parse_response(response: [u8; 8]) -> Self {
        Self::new(response[1], response[2], response[3])
    }

    /// Return the packed 24-bit big-endian version value (`b1 << 16 | b2 << 8 | b3`).
    #[must_use]
    pub const fn raw_u24(self) -> u32 {
        ((self.bytes[0] as u32) << 16) | ((self.bytes[1] as u32) << 8) | (self.bytes[2] as u32)
    }

    /// Return the 16-bit prefix `(b1 << 8) | b2` used to select session init order.
    #[must_use]
    pub const fn order_key(self) -> u16 {
        u16::from_be_bytes([self.bytes[0], self.bytes[1]])
    }

    /// Return `true` when `START_SESSION` (`0x20`) must be sent before `PREPARE` (`0x12`).
    ///
    /// Matches the vendor condition `(b[1] << 8 | b[2]) >= 0x1009`.
    #[must_use]
    pub const fn is_bootloader_order(self) -> bool {
        self.order_key() >= BOOTLOADER_ORDER_SWAP_THRESHOLD
    }

    /// Return `true` when the low version byte marks a vendor test build (`>= 0xF0`).
    #[must_use]
    pub const fn is_test_build(self) -> bool {
        self.bytes[2] >= 0xF0
    }
}

impl fmt::Display for Ns35Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let packed = self.raw_u24();
        let part0 = packed >> 18;
        let part1 = (packed & 0x3_FFFF) >> 15;
        let part2 = (packed & 0x7FFF) >> 8;
        let part3 = packed & 0xFF;
        write!(f, "{part0:02X}.{part1:02X}.{part2:02X}.{part3:02X}")
    }
}

/// Transport error category reported by an [`Ns35Port`] implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ns35IoErrorKind {
    Timeout,
    Disconnected,
    Stall,
    ShortTransfer,
    Other,
}

/// Low-level USB control-transfer failure returned by an [`Ns35Port`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[error("{message} (kind={kind:?}, actual={actual})")]
pub struct Ns35IoError {
    pub kind: Ns35IoErrorKind,
    pub actual: usize,
    pub message: String,
}

impl Ns35IoError {
    /// Construct a new transport error.
    #[must_use]
    pub fn new(kind: Ns35IoErrorKind, actual: usize, message: impl Into<String>) -> Self {
        Self {
            kind,
            actual,
            message: message.into(),
        }
    }
}

/// Errors produced by NS35 firmware validation and EP0 flashing.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
pub enum Ns35Error {
    #[error("invalid NS35 firmware image size {actual} bytes (expected {expected} bytes)")]
    InvalidImageSize { expected: usize, actual: usize },
    #[error(
        "NS35 app trailer CRC-32/JAMCRC mismatch: expected 0x{expected:08X}, computed 0x{computed:08X}"
    )]
    InvalidTrailerCrc { expected: u32, computed: u32 },
    #[error("NS35 update cancelled before erase")]
    Cancelled,
    #[error(
        "NS35 update cancelled during write at chunk {chunk_index}/{total_chunks} (offset 0x{offset:05X})"
    )]
    CancelledDuringWrite {
        chunk_index: u32,
        total_chunks: u32,
        offset: usize,
    },
    #[error("failed to read NS35 firmware version: {0}")]
    VersionReadFailed(Ns35IoError),
    #[error("short NS35 version response: got {actual} bytes, expected 8")]
    ShortVersionResponse { actual: usize },
    #[error("NS35 session initialization failed at step '{step}': {source}")]
    InitFailed {
        step: String,
        #[source]
        source: Ns35IoError,
    },
    #[error("NS35 erase command failed: {0}")]
    EraseFailed(Ns35IoError),
    #[error(
        "NS35 chunk write failed at chunk {chunk_index} (offset 0x{offset:05X}): {source}; do not retry a single chunk, restart from Start session"
    )]
    WriteFailed {
        chunk_index: u32,
        offset: usize,
        #[source]
        source: Ns35IoError,
    },
    #[error("NS35 post-restart verification mismatch: expected {expected}, read {actual}")]
    VerifyMismatch {
        expected: Ns35Version,
        actual: Ns35Version,
    },
    #[error("timed out waiting {timeout:?} for NS35 to report version after restart")]
    VerifyTimeout { timeout: Duration },
}

/// Audit report returned when [`flash_ns35`] completes post-restart polling.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ns35FlashReport {
    /// Firmware version read before session initialization.
    pub initial_version: Ns35Version,
    /// True when `START_SESSION` (`0x20`) was sent before `PREPARE` (`0x12`).
    pub swapped_init_order: bool,
    /// Number of 32-byte chunks successfully transferred (4096 on completion).
    pub chunks_written: u32,
    /// Firmware version read back after `RESTART`, if the device responded in time.
    pub post_restart_version: Option<Ns35Version>,
    /// True only when an `expected_version` was supplied and matched `post_restart_version`.
    pub verified: bool,
}

/// Abstract EP0 control-transfer port for deterministic tests and native USB backends.
pub trait Ns35Port {
    /// Perform a device-recipient vendor control IN transfer.
    ///
    /// # Errors
    /// Returns [`Ns35IoError`] when the transfer times out, stalls, disconnects, or fails.
    fn control_in(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        buf: &mut [u8],
        timeout: Duration,
    ) -> Result<usize, Ns35IoError>;

    /// Perform a device-recipient vendor control OUT transfer.
    ///
    /// # Errors
    /// Returns [`Ns35IoError`] when the transfer times out, stalls, disconnects, or fails.
    fn control_out(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
        timeout: Duration,
    ) -> Result<usize, Ns35IoError>;

    /// Sleep for `duration` (overridden in fake ports for instant deterministic tests).
    fn sleep(&mut self, duration: Duration);

    /// Reopen the NS35 USB handle after sending `RESTART`.
    ///
    /// # Errors
    /// Returns [`Ns35IoError`] while the device is absent or cannot yet be reopened.
    fn reopen_after_restart(&mut self, timeout: Duration) -> Result<(), Ns35IoError>;

    /// Current monotonic timestamp; override in tests for deterministic polling deadlines.
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Compute CRC-32/JAMCRC (bitwise inverted IEEE CRC-32) over `data`.
#[must_use]
pub fn crc32_jamcrc(data: &[u8]) -> u32 {
    const POLY: u32 = 0xEDB8_8320;
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    crc
}

/// Validate exact full-image bounds (`245_760` bytes) and return only the 128 KiB app slice.
///
/// The device accepts data starting at file offset 0 without rejecting it, so callers must
/// always flash the slice returned by this function (`0x1C000..0x3C000`).
///
/// # Errors
/// Returns [`Ns35Error::InvalidImageSize`] if `full_firmware.len() != FULL_IMAGE_SIZE`.
pub fn extract_app_payload(full_firmware: &[u8]) -> Result<&[u8], Ns35Error> {
    if full_firmware.len() != FULL_IMAGE_SIZE {
        return Err(Ns35Error::InvalidImageSize {
            expected: FULL_IMAGE_SIZE,
            actual: full_firmware.len(),
        });
    }
    Ok(&full_firmware[APP_SLICE_OFFSET..FULL_IMAGE_SIZE])
}

/// Verify the last-sector little-endian CRC-32/JAMCRC trailer on a 128 KiB app slice.
///
/// Covers `app_slice[0x1F000..0x1FFFC]` against the LE `u32` at `app_slice[0x1FFFC..0x20000]`.
///
/// # Errors
/// Returns [`Ns35Error::InvalidImageSize`] if `app_slice.len() != APP_SLICE_LEN`, or
/// [`Ns35Error::InvalidTrailerCrc`] if the computed JAMCRC disagrees with the trailer.
pub fn verify_app_trailer(app_slice: &[u8]) -> Result<u32, Ns35Error> {
    if app_slice.len() != APP_SLICE_LEN {
        return Err(Ns35Error::InvalidImageSize {
            expected: APP_SLICE_LEN,
            actual: app_slice.len(),
        });
    }
    let expected = u32::from_le_bytes([
        app_slice[TRAILER_OFFSET],
        app_slice[TRAILER_OFFSET + 1],
        app_slice[TRAILER_OFFSET + 2],
        app_slice[TRAILER_OFFSET + 3],
    ]);
    let computed = crc32_jamcrc(&app_slice[TRAILER_CRC_START..TRAILER_CRC_END]);
    if computed != expected {
        return Err(Ns35Error::InvalidTrailerCrc { expected, computed });
    }
    Ok(computed)
}

/// Read the 3-byte base version (`fw_ver_in_bin`) at `app_slice[0x1F000..0x1F003]`.
///
/// # Errors
/// Returns [`Ns35Error::InvalidImageSize`] if `app_slice.len() != APP_SLICE_LEN`.
pub fn extract_base_version(app_slice: &[u8]) -> Result<[u8; 3], Ns35Error> {
    if app_slice.len() != APP_SLICE_LEN {
        return Err(Ns35Error::InvalidImageSize {
            expected: APP_SLICE_LEN,
            actual: app_slice.len(),
        });
    }
    Ok([
        app_slice[BASE_VERSION_SLICE_OFFSET],
        app_slice[BASE_VERSION_SLICE_OFFSET + 1],
        app_slice[BASE_VERSION_SLICE_OFFSET + 2],
    ])
}

/// Read the release version (`bin_ver_new`) embedded at `app_slice[0x1F669, 0x1F66D, 0x1F671]`.
///
/// # Errors
/// Returns [`Ns35Error::InvalidImageSize`] if `app_slice.len() != APP_SLICE_LEN`.
pub fn extract_release_version(app_slice: &[u8]) -> Result<Ns35Version, Ns35Error> {
    if app_slice.len() != APP_SLICE_LEN {
        return Err(Ns35Error::InvalidImageSize {
            expected: APP_SLICE_LEN,
            actual: app_slice.len(),
        });
    }
    Ok(Ns35Version::new(
        app_slice[RELEASE_VERSION_SLICE_OFFSETS[0]],
        app_slice[RELEASE_VERSION_SLICE_OFFSETS[1]],
        app_slice[RELEASE_VERSION_SLICE_OFFSETS[2]],
    ))
}

fn read_version_with_timeout<P: Ns35Port>(
    port: &mut P,
    timeout: Duration,
) -> Result<Ns35Version, Ns35Error> {
    let mut buf = [0u8; 8];
    let actual = port
        .control_in(
            READ_VERSION.request_type,
            READ_VERSION.request,
            READ_VERSION.value,
            READ_VERSION.index,
            &mut buf,
            timeout,
        )
        .map_err(Ns35Error::VersionReadFailed)?;
    if actual != 8 {
        return Err(Ns35Error::ShortVersionResponse { actual });
    }
    Ok(Ns35Version::parse_response(buf))
}

/// Read the current NS35 firmware version over EP0 (`C0 12 0001 00C0`, IN 8).
///
/// # Errors
/// Returns [`Ns35Error::VersionReadFailed`] on I/O failure or
/// [`Ns35Error::ShortVersionResponse`] if fewer than 8 bytes are returned.
pub fn read_version<P: Ns35Port>(port: &mut P) -> Result<Ns35Version, Ns35Error> {
    read_version_with_timeout(port, CONTROL_TIMEOUT)
}

fn send_zero_out<P: Ns35Port>(port: &mut P, req: Ep0Request) -> Result<(), Ns35IoError> {
    let actual = port.control_out(
        req.request_type,
        req.request,
        req.value,
        req.index,
        &ZERO_PAYLOAD,
        CONTROL_TIMEOUT,
    )?;
    if actual != ZERO_PAYLOAD.len() {
        return Err(Ns35IoError::new(
            Ns35IoErrorKind::ShortTransfer,
            actual,
            format!(
                "short control OUT transfer for request 0x{:02X}: got {actual} bytes, expected {}",
                req.request,
                ZERO_PAYLOAD.len()
            ),
        ));
    }
    Ok(())
}

/// Execute the full NS35 EP0 flashing sequence against `port`.
///
/// Validates image length (`245_760` bytes) and the app trailer CRC-32/JAMCRC before
/// issuing any USB command. Never retries a failed chunk transfer; on error, callers must
/// abort the session and restart from session initialization.
///
/// # Errors
/// Returns [`Ns35Error`] on invalid firmware, cancellation, transfer failure, verification
/// mismatch, or post-restart timeout.
pub fn flash_ns35<P: Ns35Port>(
    port: &mut P,
    full_firmware: &[u8],
    expected_version: Option<&Ns35Version>,
    on_progress: &mut dyn FnMut(u32, u32),
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Ns35FlashReport, Ns35Error> {
    const TOTAL_CHUNKS: u32 = 4096;

    let app_slice = extract_app_payload(full_firmware)?;
    verify_app_trailer(app_slice)?;

    if cancelled() {
        return Err(Ns35Error::Cancelled);
    }

    let initial_version = read_version(port)?;

    if cancelled() {
        return Err(Ns35Error::Cancelled);
    }

    let swapped_init_order = initial_version.is_bootloader_order();
    let init_steps = if swapped_init_order {
        [("start_session", START_SESSION), ("prepare", PREPARE)]
    } else {
        [("prepare", PREPARE), ("start_session", START_SESSION)]
    };

    for (step, req) in init_steps {
        send_zero_out(port, req).map_err(|source| Ns35Error::InitFailed {
            step: step.to_owned(),
            source,
        })?;
    }

    if cancelled() {
        return Err(Ns35Error::Cancelled);
    }

    send_zero_out(port, SELECT_AND_ERASE).map_err(Ns35Error::EraseFailed)?;
    port.sleep(ERASE_WAIT);

    let (chunks, _) = app_slice.as_chunks::<CHUNK_SIZE>();
    for (chunk_index, chunk) in (0..TOTAL_CHUNKS).zip(chunks.iter()) {
        let offset = (chunk_index as usize) * CHUNK_SIZE;
        if cancelled() {
            return Err(Ns35Error::CancelledDuringWrite {
                chunk_index,
                total_chunks: TOTAL_CHUNKS,
                offset,
            });
        }

        let req = write_chunk_request(offset);
        // CRITICAL: Never retry a single chunk. The device ignores wIndex and uses an
        // internal counter, so retrying a chunk that the device already accepted shifts
        // every subsequent chunk by 32 bytes.
        let actual = port
            .control_out(
                req.request_type,
                req.request,
                req.value,
                req.index,
                chunk,
                CONTROL_TIMEOUT,
            )
            .map_err(|source| Ns35Error::WriteFailed {
                chunk_index,
                offset,
                source,
            })?;
        if actual != CHUNK_SIZE {
            return Err(Ns35Error::WriteFailed {
                chunk_index,
                offset,
                source: Ns35IoError::new(
                    Ns35IoErrorKind::ShortTransfer,
                    actual,
                    format!("short chunk write: got {actual} bytes, expected {CHUNK_SIZE}"),
                ),
            });
        }
        on_progress(chunk_index + 1, TOTAL_CHUNKS);
    }

    port.sleep(POST_WRITE_WAIT);

    // Restart disconnects or fails on real hardware; ignore transfer errors and proceed to poll.
    let mut restart_buf = [0u8; 8];
    let _ = port.control_in(
        RESTART.request_type,
        RESTART.request,
        RESTART.value,
        RESTART.index,
        &mut restart_buf,
        CONTROL_TIMEOUT,
    );

    let (post_restart_version, verified) = poll_after_restart(port, expected_version)?;
    Ok(Ns35FlashReport {
        initial_version,
        swapped_init_order,
        chunks_written: TOTAL_CHUNKS,
        post_restart_version,
        verified,
    })
}

fn poll_after_restart<P: Ns35Port>(
    port: &mut P,
    expected_version: Option<&Ns35Version>,
) -> Result<(Option<Ns35Version>, bool), Ns35Error> {
    let start = port.now();
    let mut need_reopen = true;
    let mut last_seen: Option<Ns35Version> = None;

    loop {
        let elapsed = port.now().saturating_duration_since(start);
        let remaining = VERIFY_POLL_TIMEOUT.saturating_sub(elapsed);
        let attempt_timeout = remaining.min(CONTROL_TIMEOUT).max(Duration::from_millis(1));

        if need_reopen {
            if port.reopen_after_restart(attempt_timeout).is_ok() {
                need_reopen = false;
            } else {
                if sleep_until_poll_or_deadline(port, start) {
                    break;
                }
                continue;
            }
        }

        let elapsed = port.now().saturating_duration_since(start);
        let remaining = VERIFY_POLL_TIMEOUT.saturating_sub(elapsed);
        let attempt_timeout = remaining.min(CONTROL_TIMEOUT).max(Duration::from_millis(1));

        match read_version_with_timeout(port, attempt_timeout) {
            Ok(actual) => {
                if let Some(expected) = expected_version {
                    if actual == *expected {
                        return Ok((Some(actual), true));
                    }
                    // Booting apps can transiently report 00.00.7E.00 before setting the
                    // final release byte; keep polling until the deadline.
                    last_seen = Some(actual);
                } else {
                    return Ok((Some(actual), false));
                }
            }
            Err(_) => {
                need_reopen = true;
            }
        }

        if sleep_until_poll_or_deadline(port, start) {
            break;
        }
    }

    if let (Some(expected), Some(actual)) = (expected_version, last_seen) {
        return Err(Ns35Error::VerifyMismatch {
            expected: *expected,
            actual,
        });
    }
    Err(Ns35Error::VerifyTimeout {
        timeout: VERIFY_POLL_TIMEOUT,
    })
}

fn sleep_until_poll_or_deadline<P: Ns35Port>(port: &mut P, start: Instant) -> bool {
    let elapsed = port.now().saturating_duration_since(start);
    let remaining = VERIFY_POLL_TIMEOUT.saturating_sub(elapsed);
    if remaining.is_zero() {
        return true;
    }
    port.sleep(VERIFY_POLL_INTERVAL.min(remaining));
    port.now().saturating_duration_since(start) >= VERIFY_POLL_TIMEOUT
}
