//! Windows `PnP` USB discovery, logical-volume correlation, and SCSI pass-through
//! contracts.
//!
//! This pure-Rust module translates Windows `SetupAPI` / Configuration Manager /
//! volume observations into the shared [`Snapshot`] consumed by core discovery
//! and models the bounded `SCSI_PASS_THROUGH_DIRECT` command/completion
//! contract used by the NS39 Bluetooth update mode (`8087:1024`).

use crate::discovery::{
    Disk, NativeCandidate, Snapshot, StorageIdentity, UsbIdentity, fnv1a_64, has_conflicting_model,
    is_bluetooth_storage_profile, is_guli_disk_storage_profile, is_gulikit_update_volume_label,
};
use gulikit_core::{
    identity::UsbDeviceObservation,
    package::Component,
    profile::UsbId,
    scsi::{Sense, SenseError, decode_sense},
};
use std::path::PathBuf;

const USB_CLASS_MASS_STORAGE: u8 = 0x08;
const USB_SUBCLASS_SCSI_TRANSPARENT: u8 = 0x06;
const USB_PROTOCOL_BULK_ONLY_TRANSPORT: u8 = 0x50;

/// Default per-command SCSI pass-through timeout in seconds.
pub const DEFAULT_SCSI_TIMEOUT_SECS: u32 = 5;

/// Fixed 512-byte payload block size for NS39 Bluetooth `0xF0` writes.
pub const BLUETOOTH_BLOCK_LEN: usize = 512;

/// Expected 20-byte response allocation for NS39 Bluetooth `0xF1` and `0xF2`.
pub const BLUETOOTH_RESPONSE_LEN: usize = 20;

/// Parsed USB vendor/product IDs and optional composite interface number from a
/// Windows `PnP` device instance ID (for example `USB\VID_34D3&PID_1100\...` or
/// `USB\VID_8087&PID_1024&MI_00\...`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedUsbInstanceId {
    pub usb: UsbIdentity,
    pub interface_number: Option<u8>,
}

/// Parse a Windows `PnP` USB device instance ID into [`ParsedUsbInstanceId`].
///
/// Accepts `USB\VID_XXXX&PID_YYYY\...` and composite `USB\VID_XXXX&PID_YYYY&MI_ZZ\...`
/// forms case-insensitively. Returns `None` for non-USB enumerators or malformed
/// identifiers.
#[must_use]
pub fn parse_usb_instance_id(instance_id: &str) -> Option<ParsedUsbInstanceId> {
    let trimmed = instance_id.trim();
    let mut segments = trimmed.split('\\');
    let enumerator = segments.next()?;
    if !enumerator.eq_ignore_ascii_case("USB") {
        return None;
    }
    let hardware = segments.next()?;
    let instance = segments.next()?;
    if instance.is_empty() || segments.next().is_some() {
        return None;
    }

    let mut vendor = None;
    let mut product = None;
    let mut interface_number = None;

    for token in hardware.split('&') {
        if let Some(hex) = strip_prefix_ignore_ascii_case(token, "VID_") {
            if hex.len() != 4 {
                return None;
            }
            vendor = Some(u16::from_str_radix(hex, 16).ok()?);
        } else if let Some(hex) = strip_prefix_ignore_ascii_case(token, "PID_") {
            if hex.len() != 4 {
                return None;
            }
            product = Some(u16::from_str_radix(hex, 16).ok()?);
        } else if let Some(hex) = strip_prefix_ignore_ascii_case(token, "MI_") {
            if hex.len() != 2 {
                return None;
            }
            interface_number = Some(u8::from_str_radix(hex, 16).ok()?);
        }
    }

    Some(ParsedUsbInstanceId {
        usb: UsbIdentity {
            vendor: vendor?,
            product: product?,
        },
        interface_number,
    })
}

fn strip_prefix_ignore_ascii_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    if value.len() < prefix.len() {
        return None;
    }
    let (head, tail) = value.split_at(prefix.len());
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

/// USB interface class/subclass/protocol tuple observed for a Windows USB node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowsUsbInterface {
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

impl WindowsUsbInterface {
    #[must_use]
    pub const fn is_scsi_bot(self) -> bool {
        self.class == USB_CLASS_MASS_STORAGE
            && self.subclass == USB_SUBCLASS_SCSI_TRANSPARENT
            && self.protocol == USB_PROTOCOL_BULK_ONLY_TRANSPORT
    }
}

/// Mounted Windows logical volume associated with a storage disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsLogicalVolume {
    /// Drive letter root (for example `E:\`) or volume GUID path.
    pub mount_point: PathBuf,
    /// Filesystem name reported by `GetVolumeInformationW` (for example `FAT`).
    pub fs_type: Option<String>,
    /// Volume label reported by `GetVolumeInformationW` (for example `GuliKit`).
    pub label: Option<String>,
    /// True when the volume is mounted writable and lacks `FILE_READ_ONLY_VOLUME`.
    pub writable: bool,
}

/// Storage device / SCSI LUN observed beneath a Windows USB device node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsStorageDevice {
    /// Device name or path (for example `\\.\PhysicalDrive2` or `SCSI#Disk&...`).
    pub device_name: String,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub revision: Option<String>,
    /// True when Windows reports an active disk/media node for this LUN.
    pub has_disk_node: bool,
    /// True when the disk device itself is read-only.
    pub read_only: bool,
    /// Mounted logical volumes belonging to this disk.
    pub volumes: Vec<WindowsLogicalVolume>,
}

/// Raw host observation for one enumerated Windows USB device node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsDeviceObservation {
    /// `PnP` device instance ID (for example `USB\VID_34D3&PID_1100\...`).
    pub instance_id: String,
    /// Stable USB topology location path (for example `PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(3)`).
    pub location_path: Option<String>,
    /// Per-attachment session/re-enumeration token (for example devnode handle or arrival sequence).
    pub session_token: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    /// Whether the USB device is configured and started without a `PnP` problem code.
    pub configured: bool,
    pub interfaces: Vec<WindowsUsbInterface>,
    pub storage_devices: Vec<WindowsStorageDevice>,
    /// Any partial enumeration errors encountered while inspecting this device.
    pub incomplete_reasons: Vec<String>,
}

/// Build a shared [`Snapshot`] from Windows USB device observations.
///
/// Only NS39 update-mode USB IDs (`34d3:1100` Main, `8087:1024` Bluetooth) enter
/// the candidate list; unrelated USB devices are ignored cleanly.
#[must_use]
pub fn build_snapshot(observations: &[WindowsDeviceObservation]) -> Snapshot {
    let mut candidates = Vec::new();
    let mut incomplete = Vec::new();

    for obs in observations {
        inspect_observation(obs, &mut candidates, &mut incomplete);
    }

    Snapshot {
        candidates,
        incomplete,
    }
}

/// Convert configured top-level Windows USB observations into
/// [`UsbDeviceObservation`] records suitable for
/// [`crate::discovery::identify_gulikit_devices`].
#[must_use]
pub fn to_usb_observations(observations: &[WindowsDeviceObservation]) -> Vec<UsbDeviceObservation> {
    let mut out = Vec::new();

    for obs in observations {
        if !obs.configured {
            continue;
        }
        let Some(parsed) = parse_usb_instance_id(&obs.instance_id) else {
            continue;
        };
        if parsed.interface_number.is_some() {
            continue;
        }
        let Some(location_path) = obs
            .location_path
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        let Some(session_token) = obs
            .session_token
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };

        let ancestor = session_ancestor_id(location_path);
        let generation = session_generation_id(location_path, session_token);
        let first_storage = obs.storage_devices.first();
        let storage_vendor = first_storage.and_then(|s| clean_optional(s.vendor.as_deref()));
        let storage_product = first_storage.and_then(|s| clean_optional(s.product.as_deref()));
        let volume_label = obs
            .storage_devices
            .iter()
            .flat_map(|s| s.volumes.iter())
            .find_map(|vol| clean_optional(vol.label.as_deref()));

        out.push(UsbDeviceObservation {
            ancestor,
            generation,
            usb: UsbId::new(parsed.usb.vendor, parsed.usb.product),
            manufacturer: clean_optional(obs.manufacturer.as_deref()),
            product_string: clean_optional(obs.product.as_deref()),
            bcd_device: None,
            storage_vendor,
            storage_product,
            volume_label,
        });
    }

    out
}

fn classify_windows_storage(storage_devices: &[WindowsStorageDevice]) -> (bool, bool) {
    let has_guli_disk = storage_devices.iter().any(|storage| {
        is_guli_disk_storage_profile(&StorageIdentity {
            entry: 0,
            vendor: clean_optional(storage.vendor.as_deref()),
            product: clean_optional(storage.product.as_deref()),
            revision: clean_optional(storage.revision.as_deref()),
        })
    });
    let has_update_label = storage_devices.iter().any(|storage| {
        storage.volumes.iter().any(|volume| {
            clean_optional(volume.label.as_deref())
                .is_some_and(|label| is_gulikit_update_volume_label(&label))
        })
    });
    (has_guli_disk, has_update_label)
}

fn inspect_observation(
    obs: &WindowsDeviceObservation,
    candidates: &mut Vec<NativeCandidate>,
    incomplete: &mut Vec<String>,
) {
    let Some(parsed) = parse_usb_instance_id(&obs.instance_id) else {
        return;
    };
    // Skip child composite interface nodes (`&MI_XX`) when top-level USB
    // device nodes are enumerated alongside them.
    if parsed.interface_number.is_some() {
        return;
    }
    let known_component = if parsed.usb.matches_update_mode(Component::Main) {
        Some(Component::Main)
    } else if parsed.usb.matches_update_mode(Component::Bluetooth) {
        Some(Component::Bluetooth)
    } else {
        None
    };

    let (has_guli_disk, has_update_label) = classify_windows_storage(&obs.storage_devices);

    if known_component.is_none() && !has_guli_disk && !has_update_label {
        return;
    }

    let component = known_component.unwrap_or(Component::Main);

    for reason in &obs.incomplete_reasons {
        incomplete.push(reason.clone());
    }

    if !obs.configured {
        incomplete.push(format!(
            "Windows USB device {} is not configured or has a PnP problem",
            obs.instance_id
        ));
        return;
    }

    let Some(location_path) = obs
        .location_path
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        incomplete.push(format!(
            "Windows USB device {} is missing a stable location path",
            obs.instance_id
        ));
        return;
    };
    let Some(session_token) = obs
        .session_token
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        incomplete.push(format!(
            "Windows USB device {} is missing a session generation token",
            obs.instance_id
        ));
        return;
    };

    let ancestor = session_ancestor_id(location_path);
    let generation = session_generation_id(location_path, session_token);
    let (storage_identities, disks, mount) =
        collect_storage_and_volumes(&obs.storage_devices, ancestor, incomplete);

    let conflicting_model = has_conflicting_model(
        obs.manufacturer.as_deref(),
        obs.product.as_deref(),
        &storage_identities,
    );
    let observed_profile = match component {
        Component::Main => parsed.usb.matches_update_mode(Component::Main) || has_guli_disk,
        Component::Bluetooth => storage_identities.iter().any(is_bluetooth_storage_profile),
    };
    let has_bot = obs
        .interfaces
        .iter()
        .copied()
        .any(WindowsUsbInterface::is_scsi_bot);
    let bluetooth_transport_candidate =
        component == Component::Bluetooth && (obs.interfaces.is_empty() || has_bot);
    let main_volume_candidate = if known_component.is_none() {
        has_update_label || (has_guli_disk && mount.is_some())
    } else {
        mount.is_some()
    };

    candidates.push(NativeCandidate {
        ancestor,
        generation,
        main_volume_candidate,
        bluetooth_transport_candidate,
        observed_profile,
        conflicting_model,
        usb: Some(parsed.usb),
        storage_identities,
        disks,
        mount,
    });
}

fn collect_storage_and_volumes(
    storage_devices: &[WindowsStorageDevice],
    ancestor: u64,
    incomplete: &mut Vec<String>,
) -> (Vec<StorageIdentity>, Vec<Disk>, Option<PathBuf>) {
    let mut storage_identities = Vec::new();
    let mut disks = Vec::new();
    let mut mount = None;

    for storage in storage_devices {
        let vendor = clean_optional(storage.vendor.as_deref());
        let product = clean_optional(storage.product.as_deref());
        let revision = clean_optional(storage.revision.as_deref());
        let entry = fnv1a_64(&[
            b"windows-storage-lun",
            &ancestor.to_le_bytes(),
            storage.device_name.as_bytes(),
        ]);
        storage_identities.push(StorageIdentity {
            entry,
            vendor,
            product,
            revision,
        });

        if storage.volumes.is_empty() {
            if storage.has_disk_node {
                disks.push(Disk {
                    bsd: storage.device_name.clone(),
                    mount: PathBuf::new(),
                    writable: false,
                    volume_label: None,
                });
            }
            continue;
        }

        for volume in &storage.volumes {
            if mount.is_some() {
                incomplete.push("Candidate has multiple mounted volumes".to_owned());
            } else {
                mount = Some(volume.mount_point.clone());
            }
            disks.push(Disk {
                bsd: storage.device_name.clone(),
                mount: volume.mount_point.clone(),
                writable: volume.writable && !storage.read_only,
                volume_label: clean_optional(volume.label.as_deref()),
            });
        }
    }

    disks.sort();
    storage_identities.sort();
    (storage_identities, disks, mount)
}

fn clean_optional(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn session_ancestor_id(location_path: &str) -> u64 {
    fnv1a_64(&[
        b"windows-usb-ancestor",
        location_path.to_ascii_uppercase().as_bytes(),
    ])
}

fn session_generation_id(location_path: &str, session_token: &str) -> u64 {
    fnv1a_64(&[
        b"windows-usb-generation",
        location_path.to_ascii_uppercase().as_bytes(),
        session_token.as_bytes(),
    ])
}

/// Transfer direction for a Windows `IOCTL_SCSI_PASS_THROUGH_DIRECT` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScsiDirection {
    /// `SCSI_IOCTL_DATA_OUT` (`0`).
    Out,
    /// `SCSI_IOCTL_DATA_IN` (`1`).
    In,
}

/// Validated `IOCTL_SCSI_PASS_THROUGH_DIRECT` command descriptor for NS39
/// Bluetooth vendor opcodes (`0xF0`, `0xF1`, `0xF2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsScsiCommand {
    pub opcode: u8,
    pub cdb: [u8; 10],
    pub direction: ScsiDirection,
    pub transfer_length: usize,
    pub data_out: Vec<u8>,
    pub timeout_secs: u32,
}

/// Build a bounded Windows SCSI pass-through request for an NS39 Bluetooth
/// vendor command (`0xF1` version readback, `0xF0` 512-byte write block, or
/// `0xF2` status poll).
///
/// # Errors
///
/// Returns an error for unsupported opcodes or payload sizes that violate the
/// NS39 Bluetooth protocol contract.
pub fn build_bluetooth_scsi_command(opcode: u8, data: &[u8]) -> Result<WindowsScsiCommand, String> {
    let mut cdb = [0u8; 10];
    cdb[0] = opcode;

    match opcode {
        0xf1 | 0xf2 => {
            if !data.is_empty() {
                return Err(format!(
                    "Bluetooth opcode 0x{opcode:02x} does not accept outgoing payload data"
                ));
            }
            Ok(WindowsScsiCommand {
                opcode,
                cdb,
                direction: ScsiDirection::In,
                transfer_length: BLUETOOTH_RESPONSE_LEN,
                data_out: Vec::new(),
                timeout_secs: DEFAULT_SCSI_TIMEOUT_SECS,
            })
        }
        0xf0 => {
            if data.len() != BLUETOOTH_BLOCK_LEN {
                return Err(format!(
                    "Bluetooth write opcode 0xf0 requires exactly {BLUETOOTH_BLOCK_LEN} bytes, got {}",
                    data.len()
                ));
            }
            Ok(WindowsScsiCommand {
                opcode,
                cdb,
                direction: ScsiDirection::Out,
                transfer_length: BLUETOOTH_BLOCK_LEN,
                data_out: data.to_vec(),
                timeout_secs: DEFAULT_SCSI_TIMEOUT_SECS,
            })
        }
        other => Err(format!(
            "Unsupported Bluetooth vendor SCSI opcode 0x{other:02x}"
        )),
    }
}

/// Outcome returned by a Windows `IOCTL_SCSI_PASS_THROUGH_DIRECT` call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsScsiCompletion<'a> {
    pub scsi_status: u8,
    pub data_in: &'a [u8],
    pub sense_bytes: &'a [u8],
}

/// Structured failure from validating a Windows SCSI pass-through completion.
#[derive(Debug, PartialEq, Eq)]
pub enum ScsiCompletionError {
    /// Non-zero SCSI status with decoded sense fields when present.
    NonZeroStatus {
        scsi_status: u8,
        sense: Result<Sense, SenseError>,
    },
    /// Successful SCSI status with an unexpected response payload length.
    InvalidResponseLength {
        opcode: u8,
        actual: usize,
        expected: &'static str,
    },
}

/// Validate a completed Windows SCSI pass-through response against the NS39
/// Bluetooth command contract.
///
/// # Errors
///
/// Returns [`ScsiCompletionError::NonZeroStatus`] (decoding raw sense bytes
/// through [`decode_sense`]) when `scsi_status != 0`, or
/// [`ScsiCompletionError::InvalidResponseLength`] when the response byte count
/// violates the command contract.
pub fn validate_scsi_completion(
    command: &WindowsScsiCommand,
    completion: &WindowsScsiCompletion<'_>,
) -> Result<Vec<u8>, ScsiCompletionError> {
    if completion.scsi_status != 0 {
        return Err(ScsiCompletionError::NonZeroStatus {
            scsi_status: completion.scsi_status,
            sense: decode_sense(completion.sense_bytes),
        });
    }

    match command.opcode {
        0xf0 => {
            if !completion.data_in.is_empty() {
                return Err(ScsiCompletionError::InvalidResponseLength {
                    opcode: 0xf0,
                    actual: completion.data_in.len(),
                    expected: "0 bytes",
                });
            }
            Ok(Vec::new())
        }
        0xf1 => {
            if completion.data_in.len() != BLUETOOTH_RESPONSE_LEN {
                return Err(ScsiCompletionError::InvalidResponseLength {
                    opcode: 0xf1,
                    actual: completion.data_in.len(),
                    expected: "20 bytes",
                });
            }
            Ok(completion.data_in.to_vec())
        }
        0xf2 => {
            if !(1..=BLUETOOTH_RESPONSE_LEN).contains(&completion.data_in.len()) {
                return Err(ScsiCompletionError::InvalidResponseLength {
                    opcode: 0xf2,
                    actual: completion.data_in.len(),
                    expected: "1..=20 bytes",
                });
            }
            Ok(completion.data_in.to_vec())
        }
        other => Err(ScsiCompletionError::InvalidResponseLength {
            opcode: other,
            actual: completion.data_in.len(),
            expected: "supported opcode",
        }),
    }
}

/// Windows permission and access guidance for `GuliKit` NS39 update modes.
#[must_use]
pub const fn permission_guidance(component: Component) -> &'static str {
    match component {
        Component::Main => {
            "Main update mode (34d3:1100) writes firmware to the controller's mounted FAT drive. \
Run the updater as your normal Windows user once Windows assigns a writable drive letter. \
If Windows Defender Controlled Folder Access or removable-storage policy blocks writes, allow \
the updater explicitly rather than disabling system protections."
        }
        Component::Bluetooth => {
            "Bluetooth update mode (8087:1024) uses raw Windows SCSI pass-through \
(IOCTL_SCSI_PASS_THROUGH_DIRECT). Opening the underlying storage device handle can require \
Administrator privileges when Windows denies standard-user raw device access."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{AutoDetectSnapshot, DetectedAttachment};
    use gulikit_core::scsi::SenseFormat;

    fn main_observation() -> WindowsDeviceObservation {
        WindowsDeviceObservation {
            instance_id: r"USB\VID_34D3&PID_1100\5&1A2B3C4D&0&3".to_owned(),
            location_path: Some("PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(3)".to_owned()),
            session_token: Some("session-1".to_owned()),
            manufacturer: Some("GuliKit".to_owned()),
            product: Some("NS39 Controller".to_owned()),
            configured: true,
            interfaces: vec![WindowsUsbInterface {
                class: 0x08,
                subclass: 0x06,
                protocol: 0x50,
            }],
            storage_devices: vec![WindowsStorageDevice {
                device_name: r"\\.\PhysicalDrive2".to_owned(),
                vendor: Some("GuliKit ".to_owned()),
                product: Some("Updater ".to_owned()),
                revision: Some("1.00".to_owned()),
                has_disk_node: true,
                read_only: false,
                volumes: vec![WindowsLogicalVolume {
                    mount_point: PathBuf::from(r"E:\"),
                    fs_type: Some("FAT".to_owned()),
                    label: Some("GuliKit".to_owned()),
                    writable: true,
                }],
            }],
            incomplete_reasons: Vec::new(),
        }
    }

    fn bluetooth_observation() -> WindowsDeviceObservation {
        WindowsDeviceObservation {
            instance_id: r"USB\VID_8087&PID_1024\6&9F8E7D6C&0&4".to_owned(),
            location_path: Some("PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(4)".to_owned()),
            session_token: Some("session-bt-1".to_owned()),
            manufacturer: Some("Actions".to_owned()),
            product: Some("Gamepad Updater".to_owned()),
            configured: true,
            interfaces: vec![WindowsUsbInterface {
                class: 0x08,
                subclass: 0x06,
                protocol: 0x50,
            }],
            storage_devices: vec![WindowsStorageDevice {
                device_name: r"\\.\Scsi1:".to_owned(),
                vendor: Some("Gamepad ".to_owned()),
                product: Some("Updater   ".to_owned()),
                revision: Some("1.00".to_owned()),
                has_disk_node: false,
                read_only: false,
                volumes: Vec::new(),
            }],
            incomplete_reasons: Vec::new(),
        }
    }

    #[test]
    fn parses_standard_composite_and_lowercase_windows_usb_instance_ids() {
        let main = parse_usb_instance_id(r"USB\VID_34D3&PID_1100\5&1A2B3C4D&0&3").unwrap();
        assert_eq!(
            main,
            ParsedUsbInstanceId {
                usb: UsbIdentity {
                    vendor: 0x34d3,
                    product: 0x1100,
                },
                interface_number: None,
            }
        );

        let composite =
            parse_usb_instance_id(r"usb\vid_8087&pid_1024&mi_00\6&abcd&0&0000").unwrap();
        assert_eq!(
            composite,
            ParsedUsbInstanceId {
                usb: UsbIdentity {
                    vendor: 0x8087,
                    product: 0x1024,
                },
                interface_number: Some(0),
            }
        );

        assert!(parse_usb_instance_id(r"HID\VID_34D3&PID_1100\7&1234").is_none());
        assert!(parse_usb_instance_id(r"USB\VID_34D&PID_1100\instance").is_none());
        assert!(parse_usb_instance_id(r"USB\VID_34D3&PID_1100\").is_none());
        assert!(parse_usb_instance_id(r"USB\VID_34D3&PID_1100\a\b").is_none());
    }

    #[test]
    fn single_main_device_with_writable_drive_is_ready_and_selectable() {
        let mut composite_child = main_observation();
        composite_child.instance_id = r"USB\VID_34D3&PID_1100&MI_00\6&1A2B3C4D&0&0000".to_owned();
        let snapshot = build_snapshot(&[main_observation(), composite_child]);

        assert!(snapshot.incomplete.is_empty(), "{:?}", snapshot.incomplete);
        assert_eq!(snapshot.candidates.len(), 1);
        let candidate = &snapshot.candidates[0];
        assert_eq!(
            snapshot.auto_detect(),
            AutoDetectSnapshot::Ready(DetectedAttachment {
                component: Component::Main,
                ancestor: candidate.ancestor,
                generation: candidate.generation,
            })
        );
        let selected = snapshot.select(false, Component::Main).unwrap();
        assert_eq!(selected.mount, Some(PathBuf::from(r"E:\")));
        assert!(selected.main_volume_candidate);
        assert!(!selected.bluetooth_transport_candidate);
        assert!(selected.disks.iter().any(|disk| disk.writable));
    }

    #[test]
    fn main_device_without_mounted_drive_reports_mounting_main() {
        let mut obs = main_observation();
        obs.storage_devices[0].volumes.clear();
        let snapshot = build_snapshot(&[obs]);

        assert_eq!(snapshot.auto_detect(), AutoDetectSnapshot::MountingMain);
        assert!(snapshot.select(false, Component::Main).is_err());
        assert_eq!(snapshot.candidates[0].disks.len(), 1);
        assert!(!snapshot.candidates[0].disks[0].writable);
    }

    #[test]
    fn read_only_volume_or_disk_sets_disk_writable_false() {
        let mut ro_volume = main_observation();
        ro_volume.storage_devices[0].volumes[0].writable = false;
        let snapshot = build_snapshot(&[ro_volume]);
        assert!(!snapshot.candidates[0].disks[0].writable);

        let mut ro_disk = main_observation();
        ro_disk.storage_devices[0].read_only = true;
        let snapshot = build_snapshot(&[ro_disk]);
        assert!(!snapshot.candidates[0].disks[0].writable);
    }

    #[test]
    fn single_bluetooth_device_without_disks_is_ready_and_selectable() {
        let snapshot = build_snapshot(&[bluetooth_observation()]);
        assert_eq!(snapshot.incomplete, Vec::<String>::new());
        assert_eq!(snapshot.candidates.len(), 1);
        let candidate = &snapshot.candidates[0];
        assert_eq!(candidate.disks, Vec::<Disk>::new());
        assert!(candidate.observed_profile);
        assert!(candidate.bluetooth_transport_candidate);
        assert!(!candidate.main_volume_candidate);
        assert_eq!(
            snapshot.auto_detect(),
            AutoDetectSnapshot::Ready(DetectedAttachment {
                component: Component::Bluetooth,
                ancestor: candidate.ancestor,
                generation: candidate.generation,
            })
        );
        assert!(snapshot.select(false, Component::Bluetooth).is_ok());
    }

    #[test]
    fn two_simultaneous_devices_are_ambiguous_and_refused() {
        let snapshot = build_snapshot(&[main_observation(), bluetooth_observation()]);
        assert_eq!(snapshot.candidates.len(), 2);
        assert_eq!(snapshot.auto_detect(), AutoDetectSnapshot::Ambiguous);
        assert!(snapshot.select(false, Component::Main).is_err());
        assert!(snapshot.select(false, Component::Bluetooth).is_err());
    }

    #[test]
    fn unrelated_usb_devices_are_ignored_cleanly() {
        let unrelated = WindowsDeviceObservation {
            instance_id: r"USB\VID_046D&PID_C52B\5&223344&0&1".to_owned(),
            location_path: Some("PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(1)".to_owned()),
            session_token: Some("session-9".to_owned()),
            manufacturer: Some("Logitech".to_owned()),
            product: Some("USB Receiver".to_owned()),
            configured: true,
            interfaces: Vec::new(),
            storage_devices: Vec::new(),
            incomplete_reasons: Vec::new(),
        };
        let snapshot = build_snapshot(&[unrelated]);
        assert_eq!(snapshot.candidates, Vec::<NativeCandidate>::new());
        assert_eq!(snapshot.incomplete, Vec::<String>::new());
        assert_eq!(snapshot.auto_detect(), AutoDetectSnapshot::None);
    }

    #[test]
    fn ancestor_is_stable_across_reenumeration_while_generation_changes() {
        let first = build_snapshot(&[main_observation()]);
        let mut second_obs = main_observation();
        second_obs.location_path = Some("pciroot(0)#pci(1400)#usbroot(0)#usb(3)".to_owned());
        second_obs.session_token = Some("session-2".to_owned());
        let second = build_snapshot(&[second_obs]);

        assert_eq!(first.candidates[0].ancestor, second.candidates[0].ancestor);
        assert_ne!(
            first.candidates[0].generation,
            second.candidates[0].generation
        );
    }

    #[test]
    fn conflicting_model_unconfigured_and_multiple_mounts_are_refused() {
        let mut conflicting = main_observation();
        conflicting.product = Some("KK3 Pro Controller".to_owned());
        let snapshot = build_snapshot(&[conflicting]);
        assert!(snapshot.candidates[0].conflicting_model);
        assert_eq!(snapshot.auto_detect(), AutoDetectSnapshot::Ambiguous);
        assert!(snapshot.select(true, Component::Main).is_err());

        let mut unconfigured = main_observation();
        unconfigured.configured = false;
        let snapshot = build_snapshot(&[unconfigured]);
        assert_ne!(snapshot.incomplete, Vec::<String>::new());
        assert_eq!(snapshot.auto_detect(), AutoDetectSnapshot::Ambiguous);

        let mut multi_mount = main_observation();
        multi_mount.storage_devices[0]
            .volumes
            .push(WindowsLogicalVolume {
                mount_point: PathBuf::from(r"F:\"),
                fs_type: Some("FAT".to_owned()),
                label: Some("GuliKit".to_owned()),
                writable: true,
            });
        let snapshot = build_snapshot(&[multi_mount]);
        assert!(
            snapshot
                .incomplete
                .iter()
                .any(|reason| reason.contains("multiple mounted volumes"))
        );
        assert_eq!(snapshot.auto_detect(), AutoDetectSnapshot::Ambiguous);
    }

    #[test]
    fn bluetooth_scsi_command_and_completion_enforce_protocol_contract() {
        let f1 = build_bluetooth_scsi_command(0xf1, &[]).unwrap();
        assert_eq!(f1.cdb, [0xf1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(f1.direction, ScsiDirection::In);
        assert_eq!(f1.transfer_length, 20);
        assert!(build_bluetooth_scsi_command(0xf1, &[1]).is_err());

        let f0 = build_bluetooth_scsi_command(0xf0, &[0xaa; 512]).unwrap();
        assert_eq!(f0.cdb, [0xf0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(f0.direction, ScsiDirection::Out);
        assert_eq!(f0.transfer_length, 512);
        assert!(build_bluetooth_scsi_command(0xf0, &[0xaa; 511]).is_err());

        let f2 = build_bluetooth_scsi_command(0xf2, &[]).unwrap();
        assert_eq!(f2.direction, ScsiDirection::In);
        assert!(build_bluetooth_scsi_command(0xfe, &[]).is_err());

        // Valid completions
        let ok_f1 = validate_scsi_completion(
            &f1,
            &WindowsScsiCompletion {
                scsi_status: 0,
                data_in: &[0u8; 20],
                sense_bytes: &[],
            },
        )
        .unwrap();
        assert_eq!(ok_f1.len(), 20);

        let ok_f2 = validate_scsi_completion(
            &f2,
            &WindowsScsiCompletion {
                scsi_status: 0,
                data_in: &[0],
                sense_bytes: &[],
            },
        )
        .unwrap();
        assert_eq!(ok_f2, vec![0]);

        assert!(
            validate_scsi_completion(
                &f1,
                &WindowsScsiCompletion {
                    scsi_status: 0,
                    data_in: &[0u8; 19],
                    sense_bytes: &[],
                },
            )
            .is_err()
        );

        // Fixed-format Check Condition sense decoding (Illegal Request, 0x20/0x00)
        let mut sense_buf = [0u8; 18];
        sense_buf[0] = 0x70;
        sense_buf[2] = 0x05;
        sense_buf[7] = 10;
        sense_buf[12] = 0x20;
        sense_buf[13] = 0x00;
        let err = validate_scsi_completion(
            &f1,
            &WindowsScsiCompletion {
                scsi_status: 0x02,
                data_in: &[],
                sense_bytes: &sense_buf,
            },
        )
        .unwrap_err();
        match err {
            ScsiCompletionError::NonZeroStatus {
                scsi_status: 0x02,
                sense: Ok(sense),
            } => {
                assert_eq!(sense.format, SenseFormat::Fixed);
                assert_eq!(sense.key, 0x05);
                assert_eq!(sense.asc, 0x20);
                assert_eq!(sense.ascq, 0x00);
            }
            other => panic!("unexpected completion error: {other:?}"),
        }
    }

    #[test]
    fn permission_guidance_covers_main_and_bluetooth() {
        let main_text = permission_guidance(Component::Main);
        assert!(main_text.contains("34d3:1100"));
        assert!(main_text.contains("FAT"));

        let bt_text = permission_guidance(Component::Bluetooth);
        assert!(bt_text.contains("8087:1024"));
        assert!(bt_text.contains("IOCTL_SCSI_PASS_THROUGH_DIRECT"));
    }

    #[test]
    fn non_standard_update_volume_labels_match_while_unrelated_drives_are_ignored() {
        for label in ["GuliKit", "GuliKit BT", "GuliKitPC05", "GuliKit DG3"] {
            let obs = WindowsDeviceObservation {
                instance_id: r"USB\VID_1234&PID_5678\5&AABB&0&2".to_owned(),
                location_path: Some("PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(2)".to_owned()),
                session_token: Some("session-label".to_owned()),
                manufacturer: None,
                product: None,
                configured: true,
                interfaces: vec![WindowsUsbInterface {
                    class: 0x08,
                    subclass: 0x06,
                    protocol: 0x50,
                }],
                storage_devices: vec![WindowsStorageDevice {
                    device_name: r"\\.\PhysicalDrive4".to_owned(),
                    vendor: Some("Generic".to_owned()),
                    product: Some("Flash".to_owned()),
                    revision: Some("1.00".to_owned()),
                    has_disk_node: true,
                    read_only: false,
                    volumes: vec![WindowsLogicalVolume {
                        mount_point: PathBuf::from(r"F:\"),
                        fs_type: Some("FAT".to_owned()),
                        label: Some(label.to_owned()),
                        writable: true,
                    }],
                }],
                incomplete_reasons: Vec::new(),
            };
            let snapshot = build_snapshot(&[obs]);
            assert!(snapshot.incomplete.is_empty(), "{:?}", snapshot.incomplete);
            assert_eq!(snapshot.candidates.len(), 1, "expected {label} to match");
            assert!(snapshot.candidates[0].main_volume_candidate);
            assert!(!snapshot.candidates[0].bluetooth_transport_candidate);
            assert_eq!(
                snapshot.candidates[0].disks[0].volume_label.as_deref(),
                Some(label)
            );
        }

        // Unrelated flash drives (BACKUP, NO NAME, GuliKitBackup) must be ignored.
        for unrelated_label in ["BACKUP", "NO NAME", "GuliKitBackup"] {
            let obs = WindowsDeviceObservation {
                instance_id: r"USB\VID_0951&PID_1666\5&CCDD&0&3".to_owned(),
                location_path: Some("PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(3)".to_owned()),
                session_token: Some("session-other".to_owned()),
                manufacturer: Some("Kingston".to_owned()),
                product: Some("DataTraveler".to_owned()),
                configured: true,
                interfaces: vec![WindowsUsbInterface {
                    class: 0x08,
                    subclass: 0x06,
                    protocol: 0x50,
                }],
                storage_devices: vec![WindowsStorageDevice {
                    device_name: r"\\.\PhysicalDrive5".to_owned(),
                    vendor: Some("Kingston".to_owned()),
                    product: Some("DataTraveler".to_owned()),
                    revision: Some("1.00".to_owned()),
                    has_disk_node: true,
                    read_only: false,
                    volumes: vec![WindowsLogicalVolume {
                        mount_point: PathBuf::from(r"G:\"),
                        fs_type: Some("FAT32".to_owned()),
                        label: Some(unrelated_label.to_owned()),
                        writable: true,
                    }],
                }],
                incomplete_reasons: Vec::new(),
            };
            let snapshot = build_snapshot(&[obs]);
            assert!(
                snapshot.candidates.is_empty(),
                "expected {unrelated_label} to be rejected"
            );
            assert_eq!(snapshot.incomplete, Vec::<String>::new());
        }
    }

    #[test]
    fn guli_disk_storage_identity_matches_even_with_non_standard_usb_ids() {
        let guli_disk = WindowsDeviceObservation {
            instance_id: r"USB\VID_1234&PID_ABCD\5&EEFF&0&4".to_owned(),
            location_path: Some("PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(4)".to_owned()),
            session_token: Some("session-guli".to_owned()),
            manufacturer: None,
            product: None,
            configured: true,
            interfaces: vec![WindowsUsbInterface {
                class: 0x08,
                subclass: 0x06,
                protocol: 0x50,
            }],
            storage_devices: vec![WindowsStorageDevice {
                device_name: r"\\.\PhysicalDrive6".to_owned(),
                vendor: Some("GULI ".to_owned()),
                product: Some("Disk ".to_owned()),
                revision: Some("1.00".to_owned()),
                has_disk_node: true,
                read_only: false,
                volumes: vec![WindowsLogicalVolume {
                    mount_point: PathBuf::from(r"H:\"),
                    fs_type: Some("FAT".to_owned()),
                    label: Some("GuliKit BT".to_owned()),
                    writable: true,
                }],
            }],
            incomplete_reasons: Vec::new(),
        };
        let snapshot = build_snapshot(&[guli_disk]);
        assert_eq!(snapshot.candidates.len(), 1);
        assert!(snapshot.candidates[0].observed_profile);
        assert!(snapshot.candidates[0].main_volume_candidate);
        assert_eq!(
            snapshot.candidates[0].disks[0].volume_label.as_deref(),
            Some("GuliKit BT")
        );
    }

    #[test]
    fn usb_observations_feed_shared_identity_catalog_for_pc05_and_runtime_devices() {
        use crate::discovery::identify_gulikit_devices;
        use gulikit_core::identity::{DeviceIdentification, FlashSupport, IdentificationReport};

        let unrelated = WindowsDeviceObservation {
            instance_id: r"USB\VID_046D&PID_C52B\5&223344&0&1".to_owned(),
            location_path: Some("PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(1)".to_owned()),
            session_token: Some("session-9".to_owned()),
            manufacturer: Some("Logitech".to_owned()),
            product: Some("USB Receiver".to_owned()),
            configured: true,
            interfaces: Vec::new(),
            storage_devices: Vec::new(),
            incomplete_reasons: Vec::new(),
        };

        let mut pc05 = main_observation();
        pc05.product = None;
        pc05.storage_devices[0].volumes[0].label = Some("GuliKitPC05".to_owned());

        let obs = to_usb_observations(&[unrelated, pc05]);
        assert_eq!(obs.len(), 2);
        match identify_gulikit_devices(&obs) {
            IdentificationReport::Single(DeviceIdentification::Exact {
                product_id,
                flash_support,
                ..
            }) => {
                assert_eq!(product_id, "pc05");
                assert_eq!(flash_support, FlashSupport::Unsupported);
            }
            other => panic!("expected Single Exact pc05, got {other:?}"),
        }
    }
}
