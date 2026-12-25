//! Windows native ownership boundary backed by `windows_native.c`.
//!
//! All firmware compatibility, protocol validation, and update policy remain in
//! `gulikit-core` and the pure-Rust decoders in [`crate::windows_discovery`].
#![allow(unsafe_code)]

pub use crate::discovery::{
    Disk, GuliTxtErrorKind, GuliTxtReadError, NativeCandidate, Snapshot, StorageIdentity,
};
pub use crate::windows_discovery::WindowsNs35Candidate;

use crate::{
    acquisition::AcquisitionError,
    windows_discovery::{
        BLUETOOTH_BLOCK_LEN, BLUETOOTH_RESPONSE_LEN, BridgeEnumeration, ScsiCompletionError,
        ScsiDirection, WindowsScsiCompletion, build_bluetooth_scsi_command,
        classify_win32_guli_txt_error, classify_win32_ns35_error, is_same_or_child_windows_root,
        is_win32_disconnect_error, parse_bridge_enumeration, safe_windows_main_member,
        safe_windows_untested_bin_basename, validate_scsi_completion,
    },
};
use gulikit_core::{
    ns35::{Ns35IoError, Ns35IoErrorKind, Ns35Port},
    package::Component,
    update::{
        BluetoothPort, CompletionDecision, CompletionObservation, DestinationCreationError,
        MainPort, SubmissionCompletion, SubmissionError,
    },
    version::{BT_SIGNATURE, BT_SIGNATURE_NS09T, BT_SIGNATURE_NS37, BluetoothVersion},
};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
    ptr::NonNull,
    time::{Duration, Instant},
};

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const ATTEMPT_SIZE_LIMIT: u64 = 16 * 1024 * 1024;
const MAX_GULI_TXT_BYTES: u64 = 4096;
const MAX_TRANSIENT_INCOMPLETE_POLLS: u8 = 16;

unsafe extern "C" {
    fn gu_win_enumerate_json() -> *mut c_char;
    fn gu_win_free(value: *mut c_void);

    fn gu_win_scsi_open(
        device_path_utf8: *const c_char,
        error_buf: *mut c_char,
        error_cap: usize,
        win32_error: *mut u32,
    ) -> *mut c_void;
    fn gu_win_scsi_transfer(
        handle: *mut c_void,
        cdb: *const u8,
        cdb_len: u8,
        data_in: i32,
        data_buf: *mut u8,
        data_len: u32,
        timeout_secs: u32,
        scsi_status: *mut u8,
        actual_len: *mut u32,
        sense_buf: *mut u8,
        sense_cap: u8,
        sense_len: *mut u8,
        error_buf: *mut c_char,
        error_cap: usize,
        win32_error: *mut u32,
    ) -> i32;
    fn gu_win_scsi_close(handle: *mut c_void);

    fn gu_win_ns35_open(
        instance_id_utf8: *const c_char,
        error_buf: *mut c_char,
        error_cap: usize,
        win32_error: *mut u32,
    ) -> *mut c_void;
    fn gu_win_ns35_control_transfer(
        handle: *mut c_void,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        bytes: *mut u8,
        length: u16,
        timeout_ms: u32,
        actual: *mut usize,
        error_buf: *mut c_char,
        error_cap: usize,
        win32_error: *mut u32,
    ) -> i32;
    fn gu_win_ns35_close(handle: *mut c_void);
}

fn error_string(bytes: &[c_char]) -> String {
    let raw: Vec<u8> = bytes
        .iter()
        .map(|byte| byte.to_ne_bytes()[0])
        .take_while(|byte| *byte != 0)
        .collect();
    String::from_utf8_lossy(&raw).into_owned()
}

fn timeout_to_ms(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX)
        .max(1)
}

fn is_reparse_point(metadata: &std::fs::Metadata) -> bool {
    (metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

fn enumerate_raw() -> Result<BridgeEnumeration, String> {
    // SAFETY: `gu_win_enumerate_json` returns a malloc-owned NUL-terminated UTF-8
    // string or null; `gu_win_free` is the matching deallocator.
    unsafe {
        let ptr = NonNull::new(gu_win_enumerate_json())
            .ok_or("Windows native USB enumeration allocation failed")?;
        let bytes = CStr::from_ptr(ptr.as_ptr()).to_bytes();
        let result = parse_bridge_enumeration(bytes);
        gu_win_free(ptr.as_ptr().cast());
        result
    }
}

/// Enumerate connected Windows USB update-mode candidates and correlated volumes.
///
/// # Errors
///
/// Returns an error if native enumeration fails or its JSON payload cannot be decoded.
pub fn discover() -> Result<Snapshot, String> {
    enumerate_raw().map(|enumeration| enumeration.to_snapshot())
}

/// Enumerate read-only [`gulikit_core::identity::UsbDeviceObservation`] records
/// for connected USB devices on Windows without opening any device interface.
///
/// # Errors
///
/// Returns an error if native enumeration fails or its JSON payload cannot be decoded.
pub fn discover_usb_observations()
-> Result<Vec<gulikit_core::identity::UsbDeviceObservation>, String> {
    enumerate_raw().map(|enumeration| enumeration.to_usb_observations())
}

/// Enumerate connected USB devices matching NS35 normal (`343C:0000`) or
/// bootloader (`1F29:0000`) IDs without opening any device.
///
/// # Errors
///
/// Returns an error if native enumeration fails or its JSON payload cannot be decoded.
pub fn discover_ns35() -> Result<Vec<WindowsNs35Candidate>, String> {
    enumerate_raw().map(|enumeration| enumeration.ns35_candidates)
}

fn default_lock_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .map_or_else(
            || std::env::temp_dir().join("gulikit-updater.lock"),
            |base| base.join("GuliKit").join("updater").join("updater.lock"),
        )
}

/// Cross-process advisory updater lock stored in `%LOCALAPPDATA%\GuliKit\updater\updater.lock`.
pub struct WindowsProcessLock {
    file: File,
    path: PathBuf,
}

impl Drop for WindowsProcessLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl WindowsProcessLock {
    /// Acquire the updater-wide Windows lock file without replacing or truncating it.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock directory cannot be created, another updater
    /// holds the lock, or the lock path is not an empty regular file.
    pub fn acquire() -> Result<Self, String> {
        Self::at(&default_lock_path())
    }

    fn at(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        if let Ok(existing) = std::fs::symlink_metadata(path)
            && (!existing.is_file() || is_reparse_point(&existing))
        {
            return Err("Updater lock path must be a regular non-reparse file".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|error| error.to_string())?;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        if !metadata.is_file() || is_reparse_point(&metadata) || metadata.len() != 0 {
            return Err("Updater lock must be an empty regular file".into());
        }
        file.try_lock()
            .map_err(|error| format!("Another updater owns the process lock: {error}"))?;
        let lock = Self {
            file,
            path: path.to_owned(),
        };
        lock.check()?;
        Ok(lock)
    }

    /// Revalidate that the lock file still exists and remains an empty regular file.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock file was deleted, replaced with a reparse point,
    /// or became non-empty.
    pub fn check(&self) -> Result<(), String> {
        let named = std::fs::symlink_metadata(&self.path).map_err(|error| error.to_string())?;
        if !named.is_file() || is_reparse_point(&named) || named.len() != 0 {
            return Err("Updater process lock changed; this session is invalid".into());
        }
        Ok(())
    }
}

/// Create one exclusive host `.jsonl` audit record outside any excluded controller volume.
///
/// # Errors
///
/// Returns an error if the destination directory cannot be resolved, falls on an
/// excluded controller volume, is a reparse point, or the record already exists.
pub fn create_host_record(path: &Path, excluded_mounts: &[PathBuf]) -> Result<File, String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_meta = std::fs::symlink_metadata(parent).map_err(|error| error.to_string())?;
    if !parent_meta.is_dir() || is_reparse_point(&parent_meta) {
        return Err("Attempt record directory must be a non-reparse directory".into());
    }
    let canonical_parent = std::fs::canonicalize(parent).map_err(|error| error.to_string())?;
    if excluded_mounts
        .iter()
        .filter(|mount| !mount.as_os_str().is_empty())
        .any(|mount| is_same_or_child_windows_root(&canonical_parent, mount))
    {
        return Err(
            "Attempt records must be stored on the host, outside the controller volume".into(),
        );
    }
    let name = path
        .file_name()
        .ok_or("Attempt record requires a filename")?;
    let target = canonical_parent.join(name);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&target)
        .map_err(|error| error.to_string())?;
    let meta = std::fs::symlink_metadata(&target).map_err(|error| error.to_string())?;
    if !meta.is_file() || is_reparse_point(&meta) {
        return Err("Attempt record must be a regular non-reparse file".into());
    }
    file.sync_all().map_err(|error| error.to_string())?;
    Ok(file)
}

/// Read a bounded prior attempt `.jsonl` record without following reparse points.
///
/// # Errors
///
/// Returns an error if the path is not a regular non-reparse file, exceeds 16 MiB,
/// or cannot be read.
pub fn read_attempt(path: &Path) -> Result<Vec<u8>, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|error| format!("Attempt record must be a readable regular file: {error}"))?;
    if !meta.is_file() || is_reparse_point(&meta) {
        return Err("Attempt record must be a regular non-reparse file".into());
    }
    if meta.len() > ATTEMPT_SIZE_LIMIT {
        return Err("Attempt record exceeds its size bound".into());
    }
    let file = File::open(path)
        .map_err(|error| format!("Attempt record must be a readable regular file: {error}"))?;
    let mut bytes = Vec::new();
    file.take(ATTEMPT_SIZE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > ATTEMPT_SIZE_LIMIT {
        return Err("Attempt record exceeds its size bound".into());
    }
    Ok(bytes)
}

fn validate_transport(
    snapshot: &Snapshot,
    target: &NativeCandidate,
    component: Component,
) -> Result<(), String> {
    let selected = snapshot.select(true, component)?;
    if selected.ancestor != target.ancestor || selected.generation != target.generation {
        return Err("Transport attachment changed".into());
    }
    Ok(())
}

/// Owns the updater-wide Windows process lock and selected USB attachment identity.
pub struct Session {
    pub target: NativeCandidate,
    component: Component,
    lock: WindowsProcessLock,
    scsi_device_path: Option<String>,
}

impl Session {
    /// Acquire the updater process lock and select the single matching device.
    ///
    /// # Errors
    ///
    /// Returns an error if the lock cannot be acquired or discovery refuses the selection.
    pub fn open(confirmed: bool, component: Component) -> Result<Self, String> {
        Self::open_with_lock(confirmed, component, WindowsProcessLock::acquire()?)
    }

    /// Select the single matching device while retaining an existing lock lease.
    ///
    /// # Errors
    ///
    /// Returns an error if enumeration fails, discovery refuses the selection, or
    /// the attachment changes immediately after selection.
    pub fn open_with_lock(
        confirmed: bool,
        component: Component,
        lock: WindowsProcessLock,
    ) -> Result<Self, String> {
        let enumeration = enumerate_raw()?;
        let target = enumeration.to_snapshot().select(confirmed, component)?;
        let scsi_device_path = enumeration.find_scsi_device_path(&target);
        let session = Self {
            target,
            component,
            lock,
            scsi_device_path,
        };
        session.check()?;
        Ok(session)
    }

    /// Create a durable host `.jsonl` audit record outside correlated device volumes.
    ///
    /// # Errors
    ///
    /// Returns an error if the session changed or the host record cannot be created safely.
    pub fn create_record(&mut self, path: &Path) -> Result<File, String> {
        match self.component {
            Component::Main => self.check()?,
            Component::Bluetooth => self.check_transport()?,
        }
        let excluded: Vec<PathBuf> = self
            .target
            .disks
            .iter()
            .filter(|disk| !disk.mount.as_os_str().is_empty())
            .map(|disk| disk.mount.clone())
            .collect();
        create_host_record(path, &excluded)
    }

    /// Revalidate lock ownership, discovery completeness, and exact attachment equality.
    ///
    /// # Errors
    ///
    /// Returns an error if lock identity, discovery completeness, or the target changed.
    pub fn check(&self) -> Result<(), String> {
        self.lock.check()?;
        let current = discover()?.select(true, self.component)?;
        if current != self.target {
            return Err("Selected attachment changed".into());
        }
        Ok(())
    }

    fn check_transport(&self) -> Result<(), String> {
        self.lock.check()?;
        let snapshot = discover()?;
        validate_transport(&snapshot, &self.target, self.component)
    }

    fn completion_observation(&self) -> Result<(CompletionObservation, Vec<String>), String> {
        self.lock.check()?;
        let snapshot = discover()?;
        let selected_present = snapshot
            .candidates
            .iter()
            .any(|candidate| candidate.ancestor == self.target.ancestor);
        let other_candidate_present = snapshot
            .candidates
            .iter()
            .any(|candidate| candidate.ancestor != self.target.ancestor);
        let observation = CompletionObservation {
            selected_present,
            other_candidate_present,
            discovery_complete: snapshot.incomplete.is_empty(),
            usb_events: u64::from(!selected_present),
            usb_arrivals: 0,
        };
        Ok((observation, snapshot.incomplete))
    }

    /// Open a mass-storage [`MainSession`] bound to the selected drive root.
    ///
    /// # Errors
    ///
    /// Returns an error for a different component, changed session, missing or
    /// uncorrelated mount, or non-directory/reparse mount root.
    pub fn main(self) -> Result<MainSession, String> {
        if self.component != Component::Main {
            return Err("Session selected a different component".into());
        }
        self.check()?;
        let mount = self
            .target
            .mount
            .clone()
            .ok_or("Main volume is not mounted")?;
        if !self.target.disks.iter().any(|disk| disk.mount == mount) {
            return Err("Selected mount is not a correlated device volume".into());
        }
        let meta = std::fs::symlink_metadata(&mount).map_err(|error| error.to_string())?;
        if !meta.is_dir() || is_reparse_point(&meta) {
            return Err("Selected Main volume root is not a regular directory".into());
        }
        self.check()?;
        Ok(MainSession {
            session: self,
            mount_root: mount,
            destination: None,
            untested: false,
        })
    }

    /// Open a Bluetooth [`BluetoothSession`] backed by `IOCTL_SCSI_PASS_THROUGH_DIRECT`.
    ///
    /// # Errors
    ///
    /// Returns an [`AcquisitionError`] for a different component, changed session,
    /// unqualified storage profile, mounted disk media, or Win32 open failure.
    pub fn bluetooth(self) -> Result<BluetoothSession, AcquisitionError> {
        if self.component != Component::Bluetooth {
            return Err("Session selected a different component".into());
        }
        self.check()?;
        if !self.target.storage_identities.iter().any(|identity| {
            identity.vendor.as_deref() == Some("Gamepad")
                && identity.product.as_deref() == Some("Updater")
                && identity.revision.as_deref() == Some("1.00")
        }) {
            return Err("Bluetooth requires the observed Gamepad/Updater/1.00 update profile. Exit the current mode normally, then enter Gear/Set+A Bluetooth mode and rediscover.".into());
        }
        if self
            .target
            .disks
            .iter()
            .any(|disk| !disk.mount.as_os_str().is_empty())
        {
            return Err("Bluetooth SCSI pass-through requires the qualified update profile without a mounted volume. Enter Gear/Set+A mode and rediscover.".into());
        }
        let device_path = self.scsi_device_path.clone().ok_or(
            "Bluetooth SCSI device path is unavailable. Ensure Windows enumerated the Gamepad Updater storage device.",
        )?;
        let c_path = CString::new(device_path)
            .map_err(|_| "Bluetooth SCSI device path contains an unexpected NUL byte")?;
        let mut error_buf = [0; 1024];
        let mut win32_error = 0u32;
        // SAFETY: `c_path` is NUL-terminated for the call; `error_buf` and `win32_error`
        // are valid out-pointers. The returned handle is uniquely owned and closed in `finish`.
        let handle = NonNull::new(unsafe {
            gu_win_scsi_open(
                c_path.as_ptr(),
                error_buf.as_mut_ptr(),
                error_buf.len(),
                &raw mut win32_error,
            )
        })
        .ok_or_else(|| error_string(&error_buf))?;

        let mut port = BluetoothSession {
            session: self,
            handle: Some(handle),
            finished: false,
            failed: false,
            firmware_submitted: false,
            write_gate: BluetoothWriteGate::default(),
        };
        if let Err(error) = port.session.check_transport() {
            let cleanup = port.finish();
            return Err(AcquisitionError::after_cleanup(error, cleanup));
        }
        Ok(port)
    }
}

/// Windows mass-storage volume session implementing [`MainPort`].
pub struct MainSession {
    session: Session,
    mount_root: PathBuf,
    destination: Option<File>,
    untested: bool,
}

impl MainSession {
    /// Return the selected discovery candidate metadata.
    #[must_use]
    pub fn target(&self) -> &NativeCandidate {
        &self.session.target
    }

    /// Enable untested mass-storage firmware filename admission (any safe `.bin`
    /// basename) while keeping KK3 Max strict by default.
    #[must_use]
    pub const fn with_untested(mut self, untested: bool) -> Self {
        self.untested = untested;
        self
    }

    /// Read `GULI.TXT` from the selected Main volume while distinguishing an
    /// absent file from a corrupt, unsafe, or unreadable file or changed root.
    ///
    /// # Errors
    ///
    /// Returns [`GuliTxtReadError::MissingGuliTxt`] only when the session and
    /// volume root remain intact and `GULI.TXT` does not exist; all other
    /// failures return [`GuliTxtReadError::CorruptGuliTxt`].
    pub fn read_version_classified(&mut self) -> Result<Vec<u8>, GuliTxtReadError> {
        self.check_session()
            .map_err(GuliTxtReadError::CorruptGuliTxt)?;
        match self.read_guli_txt() {
            Ok(raw) => {
                self.check_session()
                    .map_err(GuliTxtReadError::CorruptGuliTxt)?;
                Ok(raw)
            }
            Err((error, kind, raw_os_error)) => {
                let root_intact = self.check_session().is_ok();
                match classify_win32_guli_txt_error(kind, raw_os_error, root_intact) {
                    GuliTxtErrorKind::MissingGuliTxt => Err(GuliTxtReadError::MissingGuliTxt),
                    GuliTxtErrorKind::CorruptGuliTxt => {
                        Err(GuliTxtReadError::CorruptGuliTxt(error))
                    }
                }
            }
        }
    }

    fn read_guli_txt(&self) -> Result<Vec<u8>, (String, Option<std::io::ErrorKind>, Option<i32>)> {
        let guli_path = self.mount_root.join("GULI.TXT");
        let meta = std::fs::symlink_metadata(&guli_path)
            .map_err(|error| (error.to_string(), Some(error.kind()), error.raw_os_error()))?;
        if !meta.is_file() || is_reparse_point(&meta) {
            return Err(("GULI.TXT must be a regular file".into(), None, None));
        }
        let file = File::open(&guli_path)
            .map_err(|error| (error.to_string(), Some(error.kind()), error.raw_os_error()))?;
        let file_meta = file
            .metadata()
            .map_err(|error| (error.to_string(), Some(error.kind()), error.raw_os_error()))?;
        if !file_meta.is_file() || is_reparse_point(&file_meta) {
            return Err(("GULI.TXT must be a regular file".into(), None, None));
        }
        let mut bytes = Vec::new();
        file.take(MAX_GULI_TXT_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| (error.to_string(), Some(error.kind()), error.raw_os_error()))?;
        if bytes.len() as u64 > MAX_GULI_TXT_BYTES {
            return Err(("GULI.TXT exceeds 4096 bytes".into(), None, None));
        }
        Ok(bytes)
    }

    fn check_root(&self) -> Result<(), String> {
        let meta =
            std::fs::symlink_metadata(&self.mount_root).map_err(|error| error.to_string())?;
        if !meta.is_dir() || is_reparse_point(&meta) {
            return Err("Selected volume root changed; rediscovery is required".into());
        }
        Ok(())
    }
}

impl MainPort for MainSession {
    fn prepare_write(&mut self) -> Result<(), String> {
        self.check_session()?;
        let writable = self
            .session
            .target
            .disks
            .iter()
            .any(|disk| disk.mount == self.mount_root && disk.writable);
        if !writable {
            return Err("Selected Main update volume is not writable".into());
        }
        self.check_session()
    }

    fn read_version(&mut self) -> Result<Vec<u8>, String> {
        self.check_session()?;
        let raw = self.read_guli_txt().map_err(|(error, _, _)| error)?;
        self.check_session()?;
        Ok(raw)
    }

    fn read_optional_version(&mut self) -> Result<Option<Vec<u8>>, String> {
        match self.read_version_classified() {
            Ok(raw) => Ok(Some(raw)),
            Err(GuliTxtReadError::MissingGuliTxt) => Ok(None),
            Err(GuliTxtReadError::CorruptGuliTxt(error)) => Err(error),
        }
    }

    fn check_session(&mut self) -> Result<(), String> {
        self.session.check()?;
        self.check_root()
    }

    fn create_destination(&mut self, member: &str) -> Result<(), DestinationCreationError> {
        self.prepare_write()?;
        self.check_session()?;
        if self.destination.is_some() {
            return Err("A destination is already open".to_owned().into());
        }
        let basename = if self.untested {
            safe_windows_untested_bin_basename(member)
                .ok_or_else(|| "Selected firmware member is not a safe .bin filename".to_owned())?
        } else {
            if !safe_windows_main_member(member) {
                return Err(
                    "Selected firmware member is not a safe KK3 Main BIN basename"
                        .to_owned()
                        .into(),
                );
            }
            member
        };
        let path = self.mount_root.join(basename);
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| error.to_string())?;
        self.destination = Some(file);
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<usize, SubmissionError> {
        self.check_session().map_err(SubmissionError::before)?;
        self.destination
            .as_mut()
            .ok_or_else(|| SubmissionError::before("No open firmware file"))?
            .write(bytes)
            .map_err(|error| error.to_string().into())
    }

    fn flush(&mut self) -> Result<(), String> {
        self.destination
            .as_ref()
            .ok_or("No open firmware file")?
            .sync_all()
            .map_err(|error| error.to_string())
    }

    fn close(&mut self) -> Result<(), String> {
        self.destination = None;
        Ok(())
    }

    fn volume_flush(&mut self) -> Result<(), String> {
        self.close()
    }

    fn wait_for_completion(&mut self, cancelled: &mut dyn FnMut() -> bool) -> Result<bool, String> {
        let start = Instant::now();
        let mut transient_incomplete = 0_u8;
        loop {
            if cancelled() {
                return Err(
                    "Cancelled while awaiting Main completion after firmware submission".into(),
                );
            }
            let (observation, incomplete) = self.session.completion_observation()?;
            match observation.decision() {
                CompletionDecision::ExpectedDetach => return Ok(true),
                CompletionDecision::Pending => {
                    transient_incomplete = 0;
                }
                CompletionDecision::Invalidated => {
                    let transient = !observation.discovery_complete
                        && !observation.other_candidate_present
                        && transient_incomplete < MAX_TRANSIENT_INCOMPLETE_POLLS;
                    if transient {
                        transient_incomplete += 1;
                    } else {
                        return Err(format!(
                            "Unexpected topology change or incomplete discovery while awaiting Main completion (selected_present={}, other_candidate={}, incomplete={incomplete:?})",
                            observation.selected_present, observation.other_candidate_present
                        ));
                    }
                }
            }
            if start.elapsed() >= Duration::from_secs(120) {
                return self
                    .session
                    .completion_observation()?
                    .0
                    .at_deadline()
                    .map_err(str::to_owned);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    fn finish(&mut self) -> Result<(), String> {
        self.close()
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum BluetoothWriteGate {
    #[default]
    Unqualified,
    FreshInfo,
    Prepared,
}

impl BluetoothWriteGate {
    fn observe_f1(&mut self, raw: &[u8]) -> Result<(), String> {
        self.begin_f1();
        let known_signatures = [BT_SIGNATURE, BT_SIGNATURE_NS37, BT_SIGNATURE_NS09T];
        if !known_signatures
            .iter()
            .any(|signature| BluetoothVersion::parse_with_signature(raw, signature).is_ok())
        {
            gulikit_core::version::bluetooth_info(raw)
                .map_err(|error| format!("{error}; raw={raw:02x?}"))?;
        }
        *self = Self::FreshInfo;
        Ok(())
    }

    fn begin_f1(&mut self) {
        *self = Self::Unqualified;
    }

    fn unprepare(&mut self) {
        match self {
            Self::Unqualified | Self::FreshInfo => {}
            Self::Prepared => *self = Self::FreshInfo,
        }
    }

    fn is_prepared(self) -> bool {
        self == Self::Prepared
    }

    fn prepare(&mut self, lun: Option<u8>, failed: bool) -> Result<(), String> {
        self.unprepare();
        if *self != Self::FreshInfo || lun != Some(0) || failed {
            return Err(
                "Bluetooth writing requires a fresh valid F1 in this qualified LUN0 session".into(),
            );
        }
        *self = Self::Prepared;
        Ok(())
    }
}

fn scsi_error_message(opcode: u8, error: ScsiCompletionError) -> String {
    match error {
        ScsiCompletionError::NonZeroStatus { scsi_status, sense } => format!(
            "Bluetooth SCSI opcode 0x{opcode:02x} returned status 0x{scsi_status:02x} (sense={sense:?})"
        ),
        ScsiCompletionError::InvalidResponseLength {
            opcode,
            actual,
            expected,
        } => format!(
            "Bluetooth SCSI opcode 0x{opcode:02x} returned {actual} bytes (expected {expected})"
        ),
    }
}

/// Windows Bluetooth `IOCTL_SCSI_PASS_THROUGH_DIRECT` session implementing [`BluetoothPort`].
pub struct BluetoothSession {
    session: Session,
    handle: Option<NonNull<c_void>>,
    finished: bool,
    failed: bool,
    firmware_submitted: bool,
    write_gate: BluetoothWriteGate,
}

impl BluetoothSession {
    /// Close the SCSI handle without resetting the controller.
    pub fn surrender(mut self) {
        self.finished = true;
        if let Some(handle) = self.handle.take() {
            // SAFETY: unique ownership; `gu_win_scsi_close` closes and frees once.
            unsafe {
                gu_win_scsi_close(handle.as_ptr());
            }
        }
    }

    /// Create an audit record while retaining the inspected Bluetooth session.
    ///
    /// # Errors
    ///
    /// Returns an error if session validation fails or the host record cannot be created.
    pub fn create_record(&mut self, path: &Path) -> Result<File, String> {
        self.check_session()?;
        self.session.create_record(path)
    }

    /// Return the selected discovery candidate metadata.
    #[must_use]
    pub fn target(&self) -> &NativeCandidate {
        &self.session.target
    }

    /// Issue a fresh `0xF1` version readback command.
    ///
    /// # Errors
    ///
    /// Returns an error if the session check, pass-through I/O, or response validation fails.
    pub fn read_info(&mut self) -> Result<Vec<u8>, String> {
        self.command(0xf1, &[]).map_err(|error| error.message)
    }

    fn validate_opcode_state(&self, opcode: u8, data: &[u8]) -> Result<(), SubmissionError> {
        if self.failed {
            return Err(SubmissionError::before("SCSI session already failed"));
        }
        match opcode {
            0xf1 if !self.firmware_submitted && data.is_empty() => Ok(()),
            0xf0 if self.write_gate.is_prepared() && data.len() == BLUETOOTH_BLOCK_LEN => Ok(()),
            0xf2 if self.write_gate.is_prepared() && self.firmware_submitted && data.is_empty() => {
                Ok(())
            }
            _ => Err(SubmissionError::before(
                "Vendor command is not authorized in the current Bluetooth transaction state",
            )),
        }
    }

    fn execute_scsi(&mut self, opcode: u8, data: &[u8]) -> Result<Vec<u8>, SubmissionError> {
        if opcode == 0xf1 {
            self.write_gate.begin_f1();
        }
        self.check_session().map_err(SubmissionError::before)?;
        self.validate_opcode_state(opcode, data)?;
        let command =
            build_bluetooth_scsi_command(opcode, data).map_err(SubmissionError::before)?;
        let handle = self
            .handle
            .ok_or_else(|| SubmissionError::before("SCSI handle is closed"))?;

        let (data_in_flag, mut transfer_buf, data_len) = match command.direction {
            ScsiDirection::In => (
                1_i32,
                vec![0u8; command.transfer_length],
                u32::try_from(command.transfer_length)
                    .map_err(|_| SubmissionError::before("Invalid SCSI IN transfer length"))?,
            ),
            ScsiDirection::Out => (
                0_i32,
                command.data_out.clone(),
                u32::try_from(command.data_out.len())
                    .map_err(|_| SubmissionError::before("Invalid SCSI OUT transfer length"))?,
            ),
        };
        let cdb_len = u8::try_from(command.cdb.len())
            .map_err(|_| SubmissionError::before("Invalid SCSI CDB length"))?;
        let mut scsi_status = 0xFFu8;
        let mut actual_len = 0u32;
        let mut sense_buf = [0u8; 32];
        let mut sense_len = 0u8;
        let mut error_buf = [0; 1024];
        let mut win32_error = 0u32;

        if opcode == 0xf0 {
            self.firmware_submitted = true;
        }
        // SAFETY: `handle` is live and uniquely owned; all buffers and out-pointers remain
        // valid for the synchronous `DeviceIoControl` call.
        let rc = unsafe {
            gu_win_scsi_transfer(
                handle.as_ptr(),
                command.cdb.as_ptr(),
                cdb_len,
                data_in_flag,
                transfer_buf.as_mut_ptr(),
                data_len,
                command.timeout_secs,
                &raw mut scsi_status,
                &raw mut actual_len,
                sense_buf.as_mut_ptr(),
                u8::try_from(sense_buf.len()).unwrap_or(32),
                &raw mut sense_len,
                error_buf.as_mut_ptr(),
                error_buf.len(),
                &raw mut win32_error,
            )
        };
        if rc != 0 {
            self.failed = true;
            let mut err = SubmissionError::from(error_string(&error_buf));
            if opcode == 0xf0 && is_win32_disconnect_error(win32_error) {
                err.completion = SubmissionCompletion::DataSentStatusMissing;
            }
            return Err(err);
        }

        let response = self.finish_scsi_response(
            &command,
            &transfer_buf,
            scsi_status,
            actual_len,
            &sense_buf[..usize::from(sense_len).min(sense_buf.len())],
        )?;
        if opcode == 0xf1 {
            self.check_session()?;
            self.write_gate.observe_f1(&response)?;
        }
        Ok(response)
    }

    fn finish_scsi_response(
        &mut self,
        command: &crate::windows_discovery::WindowsScsiCommand,
        transfer_buf: &[u8],
        scsi_status: u8,
        actual_len: u32,
        sense_slice: &[u8],
    ) -> Result<Vec<u8>, SubmissionError> {
        let actual_usize = usize::try_from(actual_len).unwrap_or(usize::MAX);
        let validated_in: &[u8] = if command.direction == ScsiDirection::In {
            if actual_usize > transfer_buf.len() {
                self.failed = true;
                return Err(format!(
                    "SCSI pass-through returned {actual_usize} bytes exceeding buffer {}",
                    transfer_buf.len()
                )
                .into());
            }
            &transfer_buf[..actual_usize]
        } else {
            &[]
        };
        let response = validate_scsi_completion(
            command,
            &WindowsScsiCompletion {
                scsi_status,
                data_in: validated_in,
                sense_bytes: sense_slice,
            },
        )
        .map_err(|error| {
            self.failed = true;
            SubmissionError::from(scsi_error_message(command.opcode, error))
        })?;
        if command.opcode == 0xf0 && actual_usize != BLUETOOTH_BLOCK_LEN {
            self.failed = true;
            return Err(format!(
                "Bluetooth SCSI write opcode 0xf0 transferred {actual_usize} bytes (expected {BLUETOOTH_BLOCK_LEN})"
            )
            .into());
        }
        if command.opcode == 0xf1 && response.len() != BLUETOOTH_RESPONSE_LEN {
            self.failed = true;
            return Err(format!(
                "Bluetooth SCSI opcode 0xf1 returned {} bytes (expected {BLUETOOTH_RESPONSE_LEN})",
                response.len()
            )
            .into());
        }
        Ok(response)
    }
}

impl BluetoothPort for BluetoothSession {
    fn qualified_lun(&self) -> Option<u8> {
        Some(0)
    }

    fn prepare_write(&mut self) -> Result<(), String> {
        self.write_gate.unprepare();
        self.check_session()?;
        self.write_gate.prepare(Some(0), self.failed)?;
        if let Err(error) = self.check_session() {
            self.write_gate.unprepare();
            return Err(error);
        }
        Ok(())
    }

    fn check_session(&mut self) -> Result<(), String> {
        if self.finished {
            return Err("SCSI session has ended".into());
        }
        self.session.check_transport()
    }

    fn command(&mut self, opcode: u8, data: &[u8]) -> Result<Vec<u8>, SubmissionError> {
        self.execute_scsi(opcode, data)
    }

    fn completion_detached(&mut self) -> Result<bool, String> {
        let started = Instant::now();
        loop {
            let (observation, _) = self.session.completion_observation()?;
            match observation.decision() {
                CompletionDecision::ExpectedDetach => return Ok(true),
                CompletionDecision::Invalidated => {
                    return Err(
                        "Unexpected USB topology while observing the controller reboot".into(),
                    );
                }
                CompletionDecision::Pending => {}
            }
            let remaining = Duration::from_secs(5).saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return self
                    .session
                    .completion_observation()?
                    .0
                    .at_deadline()
                    .map_err(str::to_owned);
            }
            std::thread::sleep(remaining.min(Duration::from_millis(50)));
        }
    }

    fn finish(&mut self) -> Result<(), String> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        if let Some(handle) = self.handle.take() {
            // SAFETY: unique ownership; `gu_win_scsi_close` closes and frees once.
            unsafe {
                gu_win_scsi_close(handle.as_ptr());
            }
        }
        Ok(())
    }
}

impl Drop for BluetoothSession {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// Live Windows `WinUSB` EP0 control-transfer port for Switch 2 Dock (`NS35`).
pub struct WindowsNs35Port {
    handle: Option<NonNull<c_void>>,
    candidate: WindowsNs35Candidate,
}

impl WindowsNs35Port {
    /// Open an NS35 USB device through dynamically loaded `winusb.dll`.
    ///
    /// # Errors
    ///
    /// Returns an actionable error when the device disappeared, `winusb.dll` could
    /// not be loaded, or no `WinUSB` driver interface is bound to the device.
    pub fn open(candidate: &WindowsNs35Candidate) -> Result<Self, String> {
        let c_id = CString::new(candidate.instance_id.as_str())
            .map_err(|_| "NS35 USB instance ID contains an unexpected NUL byte")?;
        let mut error_buf = [0; 1024];
        let mut win32_error = 0u32;
        // SAFETY: `c_id` is NUL-terminated for the call; `error_buf` and `win32_error`
        // are valid out-pointers. The returned handle is owned until `close`.
        let handle = NonNull::new(unsafe {
            gu_win_ns35_open(
                c_id.as_ptr(),
                error_buf.as_mut_ptr(),
                error_buf.len(),
                &raw mut win32_error,
            )
        })
        .ok_or_else(|| error_string(&error_buf))?;
        Ok(Self {
            handle: Some(handle),
            candidate: candidate.clone(),
        })
    }

    /// Return the discovery candidate currently bound to this handle.
    #[must_use]
    pub fn candidate(&self) -> &WindowsNs35Candidate {
        &self.candidate
    }

    /// Close the `WinUSB` handle, device handle, and loaded `winusb.dll` reference.
    pub fn close(&mut self) {
        if let Some(handle) = self.handle.take() {
            // SAFETY: unique ownership; `gu_win_ns35_close` releases everything once.
            unsafe {
                gu_win_ns35_close(handle.as_ptr());
            }
        }
    }

    fn execute_control(
        &self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        bytes: &mut [u8],
        timeout: Duration,
    ) -> Result<usize, Ns35IoError> {
        let handle = self.handle.ok_or_else(|| {
            Ns35IoError::new(
                Ns35IoErrorKind::Disconnected,
                0,
                "NS35 WinUSB handle is closed",
            )
        })?;
        let length = u16::try_from(bytes.len()).map_err(|_| {
            Ns35IoError::new(
                Ns35IoErrorKind::Other,
                0,
                format!(
                    "EP0 control transfer length {} exceeds u16::MAX",
                    bytes.len()
                ),
            )
        })?;
        let timeout_ms = timeout_to_ms(timeout);
        let mut actual = 0usize;
        let mut error_buf = [0; 1024];
        let mut win32_error = 0u32;
        let data_ptr = if bytes.is_empty() {
            std::ptr::null_mut()
        } else {
            bytes.as_mut_ptr()
        };
        // SAFETY: `handle` is live and uniquely owned; `data_ptr`, `actual`, `error_buf`,
        // and `win32_error` stay valid until the synchronous/cancelled call returns.
        let code = unsafe {
            gu_win_ns35_control_transfer(
                handle.as_ptr(),
                request_type,
                request,
                value,
                index,
                data_ptr,
                length,
                timeout_ms,
                &raw mut actual,
                error_buf.as_mut_ptr(),
                error_buf.len(),
                &raw mut win32_error,
            )
        };
        if code == 0 {
            Ok(actual)
        } else {
            Err(Ns35IoError::new(
                classify_win32_ns35_error(win32_error),
                actual,
                error_string(&error_buf),
            ))
        }
    }
}

impl Drop for WindowsNs35Port {
    fn drop(&mut self) {
        self.close();
    }
}

impl Ns35Port for WindowsNs35Port {
    fn control_in(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        buf: &mut [u8],
        timeout: Duration,
    ) -> Result<usize, Ns35IoError> {
        self.execute_control(request_type, request, value, index, buf, timeout)
    }

    fn control_out(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
        timeout: Duration,
    ) -> Result<usize, Ns35IoError> {
        let mut buf = data.to_vec();
        self.execute_control(request_type, request, value, index, &mut buf, timeout)
    }

    fn sleep(&mut self, duration: Duration) {
        std::thread::sleep(duration);
    }

    fn reopen_after_restart(&mut self, timeout: Duration) -> Result<(), Ns35IoError> {
        self.close();
        let deadline = Instant::now() + timeout;
        loop {
            let last_error = match discover_ns35() {
                Ok(candidates) => match candidates.as_slice() {
                    [candidate] => match Self::open(candidate) {
                        Ok(port) => {
                            *self = port;
                            return Ok(());
                        }
                        Err(error) => Some(error),
                    },
                    [] => None,
                    many => {
                        return Err(Ns35IoError::new(
                            Ns35IoErrorKind::Other,
                            0,
                            format!(
                                "Found {} NS35 USB candidates after restart; keep only one Switch 2 Dock connected",
                                many.len()
                            ),
                        ));
                    }
                },
                Err(error) => Some(error),
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Ns35IoError::new(
                    Ns35IoErrorKind::Disconnected,
                    0,
                    last_error.unwrap_or_else(|| {
                        "No NS35 device (343C:0000 or 1F29:0000) reappeared after restart"
                            .to_owned()
                    }),
                ));
            }
            std::thread::sleep(remaining.min(Duration::from_millis(100)));
        }
    }
}
