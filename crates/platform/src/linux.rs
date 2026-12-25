//! Linux native transport adapters for `GuliKit` mass-storage volumes, Bluetooth
//! SCSI generic (`SG_IO`), and `NS35` Switch 2 Dock USB EP0 (`USBDEVFS_CONTROL`).
//!
//! Unsafe code in this module is restricted strictly to Linux `libc::ioctl` calls
//! whose request structures and buffers remain alive and properly aligned for the
//! synchronous kernel call.
#![allow(unsafe_code)]

pub use crate::discovery::{
    Disk, GuliTxtErrorKind, GuliTxtReadError, NativeCandidate, Snapshot, StorageIdentity,
};
pub use crate::linux_sysfs::{
    LinuxNs35Candidate, discover, discover_ns35, discover_usb_observations,
};
use crate::{
    acquisition::AcquisitionError,
    discovery::{classify_guli_txt_error, is_bluetooth_storage_profile},
    linux_sysfs::{
        SG_DEFAULT_TIMEOUT_MS, SG_DXFER_FROM_DEV, SG_DXFER_TO_DEV, SG_IO, SG_SENSE_BUFFER_LEN,
        SgIoRequest, USBDEVFS_CONTROL, UsbDevFsCtrlTransfer, classify_linux_usb_errno,
        evaluate_sg_io_result, find_scsi_generic_node, format_linux_usb_errno, observe_completion,
        permission_guidance, scsi_generic_missing_guidance, timeout_to_ms,
        validate_linux_block_name, validate_transport_snapshot,
    },
    volume::Volume,
};
use gulikit_core::{
    bot::{CommandEvidence, MaxLun},
    ns35::{Ns35IoError, Ns35IoErrorKind, Ns35Port, RESTART},
    package::Component,
    update::{
        BluetoothPort, CompletionObservation, DestinationCreationError, MainPort, SubmissionError,
    },
    version::{
        BT_SIGNATURE, BT_SIGNATURE_NS09T, BT_SIGNATURE_NS37, BluetoothVersion, MainVersion,
        bluetooth_info,
    },
};
use nix::{
    errno::Errno,
    fcntl::{OFlag, open},
    libc,
    sys::stat::Mode,
};
use std::{
    fs::File,
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const MAIN_DETACH_TIMEOUT: Duration = Duration::from_secs(20);
const MAIN_DETACH_POLL_INTERVAL: Duration = Duration::from_millis(250);
const BT_DETACH_TIMEOUT: Duration = Duration::from_secs(5);
const BT_DETACH_POLL_INTERVAL: Duration = Duration::from_millis(50);
const MAX_EINTR_READ_RETRIES: u8 = 3;

#[cfg(target_env = "musl")]
const fn as_ioctl(request: u32) -> libc::Ioctl {
    i32::from_ne_bytes(request.to_ne_bytes())
}

#[cfg(not(target_env = "musl"))]
fn as_ioctl(request: u32) -> libc::Ioctl {
    libc::Ioctl::from(request)
}

/// Owns one updater-wide process lock bound to a single physical USB attachment.
pub struct Session {
    pub target: NativeCandidate,
    component: Component,
    lock: crate::lock::ProcessLock,
}

impl Session {
    /// Create the host audit log relative to an open directory, excluding device volumes.
    ///
    /// # Errors
    ///
    /// Returns an error if attachment or lock identity changes, disk correlation
    /// is invalid, or the host record cannot be created durably outside device storage.
    pub fn create_record(&mut self, path: &Path) -> Result<File, String> {
        self.check_record_session()?;
        let devices = record_exclusions(&self.target.disks)?;
        self.check_record_session()?;
        crate::journal::create_host_record(path, &devices)
    }

    fn check_record_session(&self) -> Result<(), String> {
        match self.component {
            Component::Main => self.check(),
            Component::Bluetooth => self.check_transport(),
        }
    }

    /// Acquire the updater process lock and select one unambiguous update-mode device.
    ///
    /// # Errors
    ///
    /// Returns an error if the process lock cannot be acquired, discovery refuses
    /// the requested attachment, or its identity changes during open.
    pub fn open(confirmed: bool, component: Component) -> Result<Self, String> {
        Self::open_locked(confirmed, component, crate::lock::ProcessLock::acquire()?)
    }

    /// Open a Main session using a guardian-owned worker lease.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-worker lease, failed discovery, or a changed
    /// Main attachment.
    pub fn open_main_worker(
        confirmed: bool,
        lease: crate::lock::ProcessLock,
    ) -> Result<Self, String> {
        if !lease.is_worker_lease() {
            return Err("Main worker requires a guardian-owned lease".into());
        }
        Self::open_locked(confirmed, Component::Main, lease)
    }

    fn open_locked(
        confirmed: bool,
        component: Component,
        lock: crate::lock::ProcessLock,
    ) -> Result<Self, String> {
        let target = discover()?.select(confirmed, component)?;
        let session = Self {
            target,
            component,
            lock,
        };
        session.check()?;
        Ok(session)
    }

    /// Revalidate the process lock and selected USB attachment against sysfs.
    ///
    /// # Errors
    ///
    /// Returns an error if lock identity, discovery completeness, or the selected
    /// attachment changes.
    pub fn check(&self) -> Result<(), String> {
        self.lock.check()?;
        let current = discover()?.select(true, self.component)?;
        if current != self.target {
            return Err("Selected attachment changed".into());
        }
        Ok(())
    }

    /// Open the selected Main FAT mass-storage volume bound to its block device.
    ///
    /// # Errors
    ///
    /// Returns an error for a different component, changed session, missing or
    /// uncorrelated mount, invalid block node, or failure to open the filesystem.
    pub fn main(self) -> Result<MainSession, String> {
        if self.component != Component::Main {
            return Err("Session selected a different component".into());
        }
        self.check()?;
        let mount = self
            .target
            .mount
            .as_ref()
            .ok_or("Main volume is not mounted")?;
        let disk = self
            .target
            .disks
            .iter()
            .find(|disk| disk.mount == *mount)
            .ok_or("Selected mount is not a correlated device volume")?;
        let device = block_device_rdev(&disk.bsd)?;
        let volume = Volume::open_on_device(mount, device)?;
        self.check()?;
        Ok(MainSession {
            session: self,
            volume,
            untested: false,
        })
    }

    /// Open the selected Bluetooth update device's correlated `/dev/sgN` node for
    /// vendor SCSI commands via `SG_IO`.
    ///
    /// # Errors
    ///
    /// Returns an acquisition error for a different component, changed session,
    /// unqualified profile, attached disk media, missing `sg` node, permission
    /// denial, or failure to open `/dev/sgN`.
    pub fn bluetooth(self) -> Result<BluetoothSession, AcquisitionError> {
        if self.component != Component::Bluetooth {
            return Err("Session selected a different component".into());
        }
        self.check()?;
        if !self
            .target
            .storage_identities
            .iter()
            .any(is_bluetooth_storage_profile)
        {
            return Err("Bluetooth requires the observed Gamepad/Updater/1.00 update profile. Exit the current mode normally, then enter Gear/Set+A Bluetooth mode and rediscover.".into());
        }
        bluetooth_media_capability(&self.target.disks)?;
        let sg_path = find_scsi_generic_node(self.target.ancestor)?
            .ok_or_else(|| scsi_generic_missing_guidance().to_owned())?;
        self.check_transport()?;
        let sg_file = open_sg_device(&sg_path)?;
        self.check_transport()?;
        Ok(BluetoothSession {
            session: self,
            sg_file: Some(sg_file),
            sg_path,
            tag: 0,
            finished: false,
            failed: false,
            firmware_submitted: false,
            write_gate: BluetoothWriteGate::default(),
            evidence: None,
        })
    }

    fn completion_observation(&self) -> Result<CompletionObservation, String> {
        self.main_completion_observation()
            .map(|observed| observed.observation)
    }

    fn main_completion_observation(&self) -> Result<crate::completion::MainObservation, String> {
        self.lock.check()?;
        let snapshot = discover()?;
        let observation = observe_completion(&self.target, &snapshot);
        Ok(crate::completion::MainObservation {
            observation,
            incomplete: snapshot.incomplete,
        })
    }

    fn check_transport(&self) -> Result<(), String> {
        self.lock.check()?;
        let snapshot = discover()?;
        validate_transport_snapshot(&snapshot, &self.target, self.component)
    }
}

fn block_device_rdev(block_name: &str) -> Result<u64, String> {
    validate_linux_block_name(block_name)?;
    let path = PathBuf::from("/dev").join(block_name);
    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!("Failed to stat {}: {error}", path.display()))?;
    if !metadata.file_type().is_block_device() {
        return Err(format!(
            "Correlated disk {} is not a block device",
            path.display()
        ));
    }
    Ok(metadata.rdev())
}

fn record_exclusions(disks: &[Disk]) -> Result<Vec<u64>, String> {
    disks
        .iter()
        .map(|disk| block_device_rdev(&disk.bsd))
        .collect()
}

fn bluetooth_media_capability(disks: &[Disk]) -> Result<(), String> {
    if disks.is_empty() {
        Ok(())
    } else {
        Err("Bluetooth capture requires the qualified update profile without disk media. No volume will be unmounted; enter Gear/Set+A mode and rediscover.".into())
    }
}

fn open_sg_device(path: &Path) -> Result<File, String> {
    let fd = open(
        path,
        OFlag::O_RDWR | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|errno| {
        if matches!(errno, Errno::EACCES | Errno::EPERM) {
            format!(
                "Permission denied opening SCSI generic device {} ({errno}).\n{}",
                path.display(),
                permission_guidance(Component::Bluetooth)
            )
        } else {
            format!(
                "Failed to open SCSI generic device {}: {errno}",
                path.display()
            )
        }
    })?;
    let file = File::from(fd);
    let metadata = file
        .metadata()
        .map_err(|error| format!("Failed to inspect {}: {error}", path.display()))?;
    if !metadata.file_type().is_char_device() {
        return Err(format!(
            "SCSI generic path {} is not a character device",
            path.display()
        ));
    }
    Ok(file)
}

/// Open mass-storage Main update-mode session backed by [`Volume`].
pub struct MainSession {
    session: Session,
    volume: Volume,
    untested: bool,
}

impl MainSession {
    /// Return the discovered target currently bound to this Main session.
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
    /// absent file from a corrupt, unsafe, or unreadable file or a changed root.
    ///
    /// # Errors
    ///
    /// Returns [`GuliTxtReadError::MissingGuliTxt`] only when the session and
    /// volume root remain intact and `GULI.TXT` does not exist; all other
    /// failures return [`GuliTxtReadError::CorruptGuliTxt`].
    pub fn read_version_classified(&mut self) -> Result<Vec<u8>, GuliTxtReadError> {
        self.session
            .check()
            .map_err(GuliTxtReadError::CorruptGuliTxt)?;
        match self.volume.read_version() {
            Ok(raw) => {
                self.check_session()
                    .map_err(GuliTxtReadError::CorruptGuliTxt)?;
                Ok(raw)
            }
            Err(error) => {
                let root_intact = self.check_session().is_ok();
                match classify_guli_txt_error(&error, root_intact) {
                    GuliTxtErrorKind::MissingGuliTxt => Err(GuliTxtReadError::MissingGuliTxt),
                    GuliTxtErrorKind::CorruptGuliTxt => {
                        Err(GuliTxtReadError::CorruptGuliTxt(error))
                    }
                }
            }
        }
    }
}

impl MainPort for MainSession {
    fn prepare_write(&mut self) -> Result<(), String> {
        self.check_session()?;
        let writable =
            self.session.target.disks.iter().any(|disk| {
                Some(&disk.mount) == self.session.target.mount.as_ref() && disk.writable
            });
        if !writable {
            return Err("Selected Main update volume is not writable".into());
        }
        self.check_session()
    }

    fn read_version(&mut self) -> Result<Vec<u8>, String> {
        self.session.check()?;
        let raw = self.volume.read_version()?;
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
        self.volume.check_root()
    }

    fn create_destination(&mut self, member: &str) -> Result<(), DestinationCreationError> {
        self.prepare_write()?;
        self.check_session()?;
        let created = if self.untested {
            self.volume.create_untested(member)
        } else {
            self.volume.create(member)
        };
        created.map_err(Into::into)
    }

    fn write(&mut self, bytes: &[u8]) -> Result<usize, SubmissionError> {
        self.volume.write(bytes)
    }

    fn flush(&mut self) -> Result<(), String> {
        self.volume.flush()
    }

    fn close(&mut self) -> Result<(), String> {
        self.volume.close()
    }

    // Release the open directory handle before polling for automatic power-off so
    // our process does not hold the removable mount busy during detach.
    fn volume_flush(&mut self) -> Result<(), String> {
        self.volume.release_root()
    }

    fn wait_for_completion(&mut self, cancelled: &mut dyn FnMut() -> bool) -> Result<bool, String> {
        let start = Instant::now();
        crate::completion::wait_for_main_detach(
            || {
                if cancelled() {
                    return Err(
                        "Cancelled while awaiting Main completion after firmware submission".into(),
                    );
                }
                self.session.main_completion_observation()
            },
            || {
                let remaining = MAIN_DETACH_TIMEOUT.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return false;
                }
                std::thread::sleep(remaining.min(MAIN_DETACH_POLL_INTERVAL));
                true
            },
        )
    }

    fn finish(&mut self) -> Result<(), String> {
        self.volume.close()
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
            bluetooth_info(raw).map_err(|error| format!("{error}; raw={raw:02x?}"))?;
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

/// Live Linux Bluetooth update-mode session communicating through `/dev/sgN` (`SG_IO`).
pub struct BluetoothSession {
    session: Session,
    sg_file: Option<File>,
    sg_path: PathBuf,
    tag: u32,
    finished: bool,
    failed: bool,
    firmware_submitted: bool,
    write_gate: BluetoothWriteGate,
    evidence: Option<CommandEvidence>,
}

impl BluetoothSession {
    /// Release the `/dev/sgN` descriptor without sending any reset or device command.
    pub fn surrender(mut self) {
        self.finished = true;
        self.sg_file = None;
    }

    /// Create an audit record while retaining the inspected transport session.
    ///
    /// # Errors
    ///
    /// Rejects invalidated ownership or a path on controller storage.
    pub fn create_record(&mut self, path: &Path) -> Result<File, String> {
        self.check_session()?;
        self.session.create_record(path)
    }

    /// Return the discovered target currently bound to this Bluetooth session.
    #[must_use]
    pub fn target(&self) -> &NativeCandidate {
        &self.session.target
    }

    /// Return the `/dev/sgN` path correlated with this session.
    #[must_use]
    pub fn sg_path(&self) -> &Path {
        &self.sg_path
    }

    /// Read the fresh 20-byte `F1` version/info block from the Bluetooth updater.
    ///
    /// # Errors
    ///
    /// Returns an error if the session check, `SG_IO` request, or response validation fails.
    pub fn read_info(&mut self) -> Result<Vec<u8>, String> {
        self.command(0xf1, &[]).map_err(|error| error.message)
    }

    /// Perform a read-only standard SCSI `INQUIRY` (36 bytes) over `SG_IO`.
    ///
    /// # Errors
    ///
    /// Returns an error if the session is closed/invalidated or `SG_IO` fails.
    pub fn inquiry(&mut self) -> Result<Vec<u8>, String> {
        self.check_session()?;
        let mut buf = vec![0_u8; 36];
        let actual = self.sg_io(
            SG_DXFER_FROM_DEV,
            &[0x12, 0, 0, 0, 36, 0],
            &mut buf,
            SG_DEFAULT_TIMEOUT_MS,
        )?;
        buf.truncate(actual);
        Ok(buf)
    }

    fn sg_io(
        &self,
        direction: i32,
        cdb: &[u8],
        dxfer: &mut [u8],
        timeout_ms: u32,
    ) -> Result<usize, String> {
        let file = self
            .sg_file
            .as_ref()
            .ok_or_else(|| "SCSI generic session is closed".to_owned())?;
        let mut sense = [0_u8; SG_SENSE_BUFFER_LEN];
        let mut hdr = SgIoRequest::build(
            direction,
            cdb.as_ptr(),
            cdb.len(),
            dxfer.as_mut_ptr().cast(),
            dxfer.len(),
            sense.as_mut_ptr(),
            sense.len(),
            timeout_ms,
        )?;
        // SAFETY: `file` is a live open `/dev/sgN` descriptor; `hdr`, `cdb`, `dxfer`,
        // and `sense` all remain alive and uniquely borrowed for the synchronous `SG_IO`
        // ioctl call, and no pointers escape this function.
        let ret = unsafe { libc::ioctl(file.as_raw_fd(), as_ioctl(SG_IO), &raw mut hdr) };
        if ret < 0 {
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if matches!(errno, libc::EACCES | libc::EPERM) {
                return Err(format!(
                    "SG_IO permission denied on {} (errno {errno}).\n{}",
                    self.sg_path.display(),
                    permission_guidance(Component::Bluetooth)
                ));
            }
            return Err(format!(
                "SG_IO ioctl failed on {} (errno {errno}): {}",
                self.sg_path.display(),
                std::io::Error::from_raw_os_error(errno)
            ));
        }
        evaluate_sg_io_result(&hdr, dxfer.len(), &sense)
    }

    fn vendor_command(&mut self, opcode: u8, data: &[u8]) -> Result<Vec<u8>, String> {
        if opcode == 0xf1 {
            self.write_gate.begin_f1();
        }
        self.check_session()?;
        if self.failed {
            return Err("SG_IO session already failed".into());
        }
        match opcode {
            0xf1 if !self.firmware_submitted && data.is_empty() => {}
            0xf0 if self.write_gate.is_prepared() && data.len() == 512 => {}
            0xf2 if self.write_gate.is_prepared() && self.firmware_submitted && data.is_empty() => {
            }
            _ => {
                return Err(
                    "Vendor command is not authorized in the current Bluetooth transaction state"
                        .into(),
                );
            }
        }
        let tag = self
            .tag
            .checked_add(1)
            .ok_or("SG_IO command tag exhausted")?;
        self.tag = tag;
        let requested = if opcode == 0xf0 { 512 } else { 20 };
        self.evidence = Some(CommandEvidence {
            tag,
            opcode,
            requested,
            cbw_actual: None,
            cbw_error: None,
            data_actual: None,
            data_in: None,
            csw_reads: 0,
            csw_raw: Vec::new(),
            csw_actual: None,
            csw_errors: Vec::new(),
            stall_clear: None,
            stall_clear_elapsed: None,
            f2_zero_residue_quirk: false,
        });
        if opcode == 0xf0 {
            self.firmware_submitted = true;
        }

        let mut cdb = [0_u8; 10];
        cdb[0] = opcode;

        let raw = match self.dispatch_vendor_sg_io(opcode, &cdb, data) {
            Ok(raw) => raw,
            Err(error) => {
                self.failed = true;
                return Err(error);
            }
        };
        if opcode == 0xf1 {
            self.check_session()?;
            self.write_gate.observe_f1(&raw)?;
        }
        Ok(raw)
    }

    fn dispatch_vendor_sg_io(
        &mut self,
        opcode: u8,
        cdb: &[u8; 10],
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        match opcode {
            0xf0 => {
                let mut out_buf = [0_u8; 512];
                out_buf.copy_from_slice(data);
                let actual =
                    self.sg_io(SG_DXFER_TO_DEV, cdb, &mut out_buf, SG_DEFAULT_TIMEOUT_MS)?;
                if let Some(evidence) = self.evidence.as_mut() {
                    evidence.data_actual = Some(actual);
                }
                if actual != 512 {
                    return Err(format!(
                        "SG_IO short F0 OUT transfer: actual={actual} expected=512"
                    ));
                }
                Ok(Vec::new())
            }
            0xf1 => {
                let mut in_buf = vec![0_u8; 20];
                let actual =
                    self.sg_io(SG_DXFER_FROM_DEV, cdb, &mut in_buf, SG_DEFAULT_TIMEOUT_MS)?;
                in_buf.truncate(actual);
                if let Some(evidence) = self.evidence.as_mut() {
                    evidence.data_actual = Some(actual);
                    evidence.data_in = Some(in_buf.clone());
                }
                if actual != 20 {
                    return Err(format!(
                        "SG_IO invalid F1 response length: actual={actual} expected=20 raw={in_buf:02x?}"
                    ));
                }
                Ok(in_buf)
            }
            0xf2 => {
                let mut in_buf = vec![0_u8; 20];
                let actual =
                    self.sg_io(SG_DXFER_FROM_DEV, cdb, &mut in_buf, SG_DEFAULT_TIMEOUT_MS)?;
                in_buf.truncate(actual);
                if let Some(evidence) = self.evidence.as_mut() {
                    evidence.data_actual = Some(actual);
                    evidence.data_in = Some(in_buf.clone());
                }
                if !(1..=20).contains(&actual) {
                    return Err(format!(
                        "SG_IO invalid F2 response length: actual={actual} expected=1..=20 raw={in_buf:02x?}"
                    ));
                }
                Ok(in_buf)
            }
            _ => unreachable!("opcode validated above"),
        }
    }
}

impl BluetoothPort for BluetoothSession {
    fn take_transport_evidence(&mut self) -> Option<CommandEvidence> {
        self.evidence.take()
    }

    fn lun_evidence(&self) -> Option<MaxLun> {
        None
    }

    fn qualified_lun(&self) -> Option<u8> {
        Some(0)
    }

    fn prepare_write(&mut self) -> Result<(), String> {
        self.write_gate.unprepare();
        self.check_session()?;
        self.write_gate.prepare(self.qualified_lun(), self.failed)?;
        if let Err(error) = self.check_session() {
            self.write_gate.unprepare();
            return Err(error);
        }
        Ok(())
    }

    fn check_session(&mut self) -> Result<(), String> {
        if self.finished {
            return Err("SCSI generic session has ended".into());
        }
        self.session.check_transport()
    }

    fn command(&mut self, opcode: u8, data: &[u8]) -> Result<Vec<u8>, SubmissionError> {
        self.evidence = None;
        let before = self.tag;
        let result = self.vendor_command(opcode, data);
        let attempted = self.tag != before;
        result.map_err(|message| {
            if attempted {
                self.failed = true;
                SubmissionError::from(message)
            } else {
                SubmissionError::before(message)
            }
        })
    }

    fn completion_detached(&mut self) -> Result<bool, String> {
        let started = Instant::now();
        crate::completion::wait_for_expected_reboot(
            || self.session.completion_observation(),
            || {
                let remaining = BT_DETACH_TIMEOUT.saturating_sub(started.elapsed());
                if remaining.is_zero() {
                    return false;
                }
                std::thread::sleep(remaining.min(BT_DETACH_POLL_INTERVAL));
                true
            },
        )
    }

    fn finish(&mut self) -> Result<(), String> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        // Closing `/dev/sgN` releases the descriptor without resetting the device
        // or detaching kernel drivers.
        self.sg_file = None;
        Ok(())
    }
}

impl Drop for BluetoothSession {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// Open a Main update-mode session and read and parse `GULI.TXT`.
///
/// # Errors
///
/// Returns an error if the Main session cannot be acquired, `GULI.TXT` cannot
/// be read, or its contents do not identify a known version.
pub fn read_main(confirmed: bool) -> Result<(NativeCandidate, Vec<u8>, MainVersion), String> {
    let mut port = Session::open(confirmed, Component::Main)?.main()?;
    let raw = port.read_version()?;
    let version = MainVersion::parse(&raw).map_err(|error| error.to_string())?;
    Ok((port.session.target.clone(), raw, version))
}

/// Live Linux `usbfs` (`USBDEVFS_CONTROL`) EP0 control-transfer port for `NS35`.
pub struct LinuxNs35Port {
    file: Option<File>,
    candidate: LinuxNs35Candidate,
}

impl LinuxNs35Port {
    /// Open an `NS35` `/dev/bus/usb/BBB/DDD` node for EP0 control transfers.
    ///
    /// # Errors
    ///
    /// Returns an error if the device node disappeared, permissions were denied
    /// (with `udev` guidance), or the path is not a character device.
    pub fn open(candidate: &LinuxNs35Candidate) -> Result<Self, String> {
        let fd = open(
            &candidate.dev_path,
            OFlag::O_RDWR | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|errno| {
            let raw = errno as i32;
            format_linux_usb_errno(raw, &format!("open {}", candidate.dev_path.display()))
        })?;
        let file = File::from(fd);
        let metadata = file.metadata().map_err(|error| {
            format!(
                "Failed to inspect {}: {error}",
                candidate.dev_path.display()
            )
        })?;
        if !metadata.file_type().is_char_device() {
            return Err(format!(
                "NS35 USB device path {} is not a character device",
                candidate.dev_path.display()
            ));
        }
        Ok(Self {
            file: Some(file),
            candidate: candidate.clone(),
        })
    }

    /// Return the discovery candidate currently bound to this handle.
    #[must_use]
    pub fn candidate(&self) -> &LinuxNs35Candidate {
        &self.candidate
    }

    /// Close the underlying `/dev/bus/usb/BBB/DDD` file descriptor.
    pub fn close(&mut self) {
        self.file = None;
    }

    fn execute_control(
        &self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        buf: &mut [u8],
        timeout: Duration,
        allow_eintr_retry: bool,
    ) -> Result<usize, Ns35IoError> {
        let file = self.file.as_ref().ok_or_else(|| {
            Ns35IoError::new(
                Ns35IoErrorKind::Disconnected,
                0,
                "NS35 USB handle is closed",
            )
        })?;
        let deadline = Instant::now() + timeout;
        let mut retries = 0_u8;
        loop {
            let remaining = if retries == 0 {
                timeout
            } else {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(Ns35IoError::new(
                        Ns35IoErrorKind::Timeout,
                        0,
                        "USBDEVFS_CONTROL timed out after EINTR retry",
                    ));
                }
                left
            };
            let mut ctrl = UsbDevFsCtrlTransfer::build(
                request_type,
                request,
                value,
                index,
                buf.as_mut_ptr().cast(),
                buf.len(),
                remaining,
            )
            .map_err(|message| Ns35IoError::new(Ns35IoErrorKind::Other, 0, message))?;
            // SAFETY: `file` is a live `/dev/bus/usb/BBB/DDD` descriptor, `ctrl` and
            // `buf` stay alive and properly sized for the synchronous `USBDEVFS_CONTROL`
            // ioctl call, and no pointers escape this function.
            let ret =
                unsafe { libc::ioctl(file.as_raw_fd(), as_ioctl(USBDEVFS_CONTROL), &raw mut ctrl) };
            if ret >= 0 {
                let actual = usize::try_from(ret).map_err(|_| {
                    Ns35IoError::new(
                        Ns35IoErrorKind::Other,
                        0,
                        format!("USBDEVFS_CONTROL returned invalid count {ret}"),
                    )
                })?;
                if actual > buf.len() {
                    return Err(Ns35IoError::new(
                        Ns35IoErrorKind::Other,
                        actual,
                        format!(
                            "USBDEVFS_CONTROL returned {actual} bytes exceeding buffer length {}",
                            buf.len()
                        ),
                    ));
                }
                return Ok(actual);
            }
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            if errno == libc::EINTR && allow_eintr_retry && retries < MAX_EINTR_READ_RETRIES {
                retries += 1;
                continue;
            }
            let message = if errno == libc::EINTR && !allow_eintr_retry {
                "USBDEVFS_CONTROL interrupted by signal (EINTR); refusing automatic retry"
                    .to_owned()
            } else {
                format_linux_usb_errno(errno, "USBDEVFS_CONTROL")
            };
            return Err(Ns35IoError::new(
                classify_linux_usb_errno(errno),
                0,
                message,
            ));
        }
    }
}

impl Drop for LinuxNs35Port {
    fn drop(&mut self) {
        self.close();
    }
}

impl Ns35Port for LinuxNs35Port {
    fn control_in(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        buf: &mut [u8],
        timeout: Duration,
    ) -> Result<usize, Ns35IoError> {
        // Only idempotent reads may retry EINTR; never retry the RESTART command.
        let is_restart =
            request == RESTART.request && value == RESTART.value && index == RESTART.index;
        self.execute_control(
            request_type,
            request,
            value,
            index,
            buf,
            timeout,
            !is_restart,
        )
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
        // Copy into a local mutable buffer so we never cast `*const u8` to `*mut c_void`.
        // Never retry OUT transfers on ETIMEDOUT or EINTR (strict NS35 chunk invariant).
        let mut buf = data.to_vec();
        self.execute_control(
            request_type,
            request,
            value,
            index,
            &mut buf,
            timeout,
            false,
        )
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
