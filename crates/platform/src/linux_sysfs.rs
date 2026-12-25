//! Linux sysfs USB discovery and `/proc/mounts` mount-correlation adapter.
//!
//! This read-only adapter builds the same [`Snapshot`] consumed by macOS so
//! passive detection and candidate selection follow identical core rules.

use crate::discovery::{
    Disk, NativeCandidate, Snapshot, StorageIdentity, UsbIdentity, fnv1a_64, has_conflicting_model,
    is_bluetooth_storage_profile, is_guli_disk_storage_profile, is_gulikit_update_volume_label,
};
use gulikit_core::{
    device::Discovery,
    identity::UsbDeviceObservation,
    ns35::{NS35_BOOTLOADER_VID_PID, NS35_NORMAL_VID_PID, Ns35IoErrorKind},
    package::Component,
    profile::UsbId,
    scsi::decode_sense,
    update::CompletionObservation,
};
use std::{
    ffi::c_void,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    time::Duration,
};

/// Default Linux sysfs USB device directory.
pub const DEFAULT_USB_SYSFS_ROOT: &str = "/sys/bus/usb/devices";

/// Default Linux mount table file.
pub const DEFAULT_PROC_MOUNTS: &str = "/proc/mounts";

const USB_CLASS_MASS_STORAGE: u8 = 0x08;
const USB_SUBCLASS_SCSI_TRANSPARENT: u8 = 0x06;
const USB_PROTOCOL_BULK_ONLY_TRANSPORT: u8 = 0x50;

/// One parsed entry from Linux `/proc/mounts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountEntry {
    pub device: String,
    pub mount_point: PathBuf,
    pub fs_type: String,
    pub writable: bool,
}

/// Unescape octal escapes (`\040`, `\011`, `\012`, `\134`, etc.) in a `/proc/mounts` field.
#[must_use]
pub fn unescape_proc_mount_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && let Some(value) =
                decode_octal_byte(bytes[index + 1], bytes[index + 2], bytes[index + 3])
        {
            decoded.push(value);
            index += 4;
            continue;
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(decoded)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

fn decode_octal_byte(hundreds: u8, tens: u8, ones: u8) -> Option<u8> {
    if !(b'0'..=b'3').contains(&hundreds)
        || !(b'0'..=b'7').contains(&tens)
        || !(b'0'..=b'7').contains(&ones)
    {
        return None;
    }
    Some((hundreds - b'0') * 64 + (tens - b'0') * 8 + (ones - b'0'))
}

/// Parse Linux `/proc/mounts` content into structured [`MountEntry`] records.
#[must_use]
pub fn parse_proc_mounts(content: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split_ascii_whitespace();
        let (Some(raw_device), Some(raw_mount), Some(fs_type), Some(options)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let writable =
            options.split(',').any(|opt| opt == "rw") && !options.split(',').any(|opt| opt == "ro");
        entries.push(MountEntry {
            device: unescape_proc_mount_field(raw_device),
            mount_point: PathBuf::from(unescape_proc_mount_field(raw_mount)),
            fs_type: fs_type.to_owned(),
            writable,
        });
    }
    entries
}

/// Discover `GuliKit` update-mode devices from `/sys/bus/usb/devices` and `/proc/mounts`.
///
/// # Errors
///
/// Returns an error if the USB sysfs root or `/proc/mounts` cannot be read.
pub fn discover() -> Result<Snapshot, String> {
    discover_at(
        Path::new(DEFAULT_USB_SYSFS_ROOT),
        Path::new(DEFAULT_PROC_MOUNTS),
    )
}

/// Discover `GuliKit` update-mode devices from the given sysfs USB root and mounts file.
///
/// # Errors
///
/// Returns an error if `usb_root` or `mounts_path` cannot be read.
pub fn discover_at(usb_root: &Path, mounts_path: &Path) -> Result<Snapshot, String> {
    let mounts_content = fs::read_to_string(mounts_path).map_err(|error| {
        format!(
            "Failed to read mounts file {}: {error}",
            mounts_path.display()
        )
    })?;
    let mounts = parse_proc_mounts(&mounts_content);
    discover_with_mounts(usb_root, &mounts)
}

/// Discover `GuliKit` update-mode devices from `usb_root` using pre-parsed mount entries.
///
/// # Errors
///
/// Returns an error if `usb_root` cannot be enumerated.
pub fn discover_with_mounts(usb_root: &Path, mounts: &[MountEntry]) -> Result<Snapshot, String> {
    let entries = sorted_dir_entries(usb_root).map_err(|error| {
        format!(
            "Failed to read USB sysfs root {}: {error}",
            usb_root.display()
        )
    })?;

    let mut candidates = Vec::new();
    let mut incomplete = Vec::new();

    for (name, device_path) in entries {
        // USB interface symlinks look like `1-1:1.0`; only visit USB device nodes.
        if name.contains(':') || !device_path.is_dir() {
            continue;
        }
        inspect_usb_device(
            &name,
            &device_path,
            mounts,
            &mut candidates,
            &mut incomplete,
        );
    }

    Ok(Snapshot {
        candidates,
        incomplete,
    })
}

/// Enumerate read-only [`UsbDeviceObservation`] records for all configured USB
/// devices under `/sys/bus/usb/devices`, correlated with `/proc/mounts`.
///
/// Feed the result into [`crate::discovery::identify_gulikit_devices`] for
/// optional normal-mode or multi-device identification across all `GuliKit`
/// controllers, adapters, and docks.
///
/// # Errors
///
/// Returns an error if the USB sysfs root or `/proc/mounts` cannot be read.
pub fn discover_usb_observations() -> Result<Vec<UsbDeviceObservation>, String> {
    discover_usb_observations_at(
        Path::new(DEFAULT_USB_SYSFS_ROOT),
        Path::new(DEFAULT_PROC_MOUNTS),
    )
}

/// Enumerate read-only [`UsbDeviceObservation`] records from the given sysfs
/// USB root and mounts file.
///
/// # Errors
///
/// Returns an error if `usb_root` or `mounts_path` cannot be read.
pub fn discover_usb_observations_at(
    usb_root: &Path,
    mounts_path: &Path,
) -> Result<Vec<UsbDeviceObservation>, String> {
    let mounts_content = fs::read_to_string(mounts_path).map_err(|error| {
        format!(
            "Failed to read mounts file {}: {error}",
            mounts_path.display()
        )
    })?;
    let mounts = parse_proc_mounts(&mounts_content);
    discover_usb_observations_with_mounts(usb_root, &mounts)
}

/// Enumerate read-only [`UsbDeviceObservation`] records from `usb_root` using
/// pre-parsed mount entries.
///
/// # Errors
///
/// Returns an error if `usb_root` cannot be enumerated.
pub fn discover_usb_observations_with_mounts(
    usb_root: &Path,
    mounts: &[MountEntry],
) -> Result<Vec<UsbDeviceObservation>, String> {
    let entries = sorted_dir_entries(usb_root).map_err(|error| {
        format!(
            "Failed to read USB sysfs root {}: {error}",
            usb_root.display()
        )
    })?;

    let mut observations = Vec::new();
    let mut ignored = Vec::new();

    for (name, device_path) in entries {
        if name.contains(':') || !device_path.is_dir() {
            continue;
        }
        let Some((vendor, product)) = read_usb_ids(&name, &device_path, &mut ignored) else {
            continue;
        };
        let Some((busnum, devnum, devpath)) = read_session_keys(&name, &device_path, &mut ignored)
        else {
            continue;
        };
        if !check_configuration_value(&name, &device_path, &mut ignored) {
            continue;
        }

        let ancestor = session_ancestor_id(busnum, &devpath);
        let generation = session_generation_id(busnum, devnum, &devpath);
        let manufacturer = read_optional_field(&device_path, "manufacturer", &mut ignored);
        let product_string = read_optional_field(&device_path, "product", &mut ignored);
        let bcd_device = read_optional_field(&device_path, "bcdDevice", &mut ignored)
            .and_then(|raw| parse_hex_u16(&raw));

        let mut storage_identities = Vec::new();
        let mut disks = Vec::new();
        let mut mount = None;
        collect_scsi_and_block(
            &device_path,
            ancestor,
            mounts,
            &mut storage_identities,
            &mut disks,
            &mut mount,
            &mut ignored,
        );
        storage_identities.sort();

        let (storage_vendor, storage_product) = storage_identities
            .first()
            .map_or((None, None), |id| (id.vendor.clone(), id.product.clone()));
        let volume_label = mount.as_deref().and_then(volume_label_from_mount);

        observations.push(UsbDeviceObservation {
            ancestor,
            generation,
            usb: UsbId::new(vendor, product),
            manufacturer,
            product_string,
            bcd_device,
            storage_vendor,
            storage_product,
            volume_label,
        });
    }

    Ok(observations)
}

/// Perform a read-only Main update-mode inspection (`GULI.TXT`) on Linux using
/// `/sys/bus/usb/devices` and `/proc/mounts`.
///
/// # Errors
///
/// Returns an error if discovery fails, selection is ambiguous or unconfirmed,
/// no mounted Main volume is available, the attachment changes during readback,
/// or `GULI.TXT` cannot be safely read.
#[cfg(unix)]
pub fn probe_main(confirm_ns39: bool) -> Result<(NativeCandidate, Vec<u8>), String> {
    probe_main_at(
        Path::new(DEFAULT_USB_SYSFS_ROOT),
        Path::new(DEFAULT_PROC_MOUNTS),
        confirm_ns39,
    )
}

/// Perform a read-only Main update-mode inspection (`GULI.TXT`) against the
/// supplied sysfs USB root and mounts file.
///
/// # Errors
///
/// Returns an error if discovery fails, selection is ambiguous or unconfirmed,
/// no mounted Main volume is available, the attachment changes during readback,
/// or `GULI.TXT` cannot be safely read.
#[cfg(unix)]
pub fn probe_main_at(
    usb_root: &Path,
    mounts_path: &Path,
    confirm_ns39: bool,
) -> Result<(NativeCandidate, Vec<u8>), String> {
    let snapshot = discover_at(usb_root, mounts_path)?;
    let target = snapshot.select(confirm_ns39, Component::Main)?;
    let mount = target
        .mount
        .as_deref()
        .ok_or_else(|| "Selected Main candidate has no mounted volume".to_owned())?;
    let volume = crate::volume::Volume::open(mount)?;
    let rechecked = discover_at(usb_root, mounts_path)?.select(true, Component::Main)?;
    if rechecked.ancestor != target.ancestor || rechecked.generation != target.generation {
        return Err("Main volume attachment changed during inspection".to_owned());
    }
    let raw = volume.read_version()?;
    volume.check_root()?;
    Ok((target, raw))
}

/// Least-privilege Linux `udev` setup guidance for `GuliKit` NS39 update modes.
#[must_use]
pub const fn permission_guidance(component: Component) -> &'static str {
    match component {
        Component::Main => {
            "Main update mode (34d3:1100) writes firmware to the controller's mounted FAT volume. \
Run the updater as your normal desktop user with a writable user mount rather than as root. \
For least-privilege local session access via udev (for example contrib/linux/70-gulikit-updater.rules \
installed to /etc/udev/rules.d/70-gulikit-updater.rules):\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"34d3\", ATTR{idProduct}==\"1100\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"8087\", ATTR{idProduct}==\"1024\", TAG+=\"uaccess\"\n\
Then reload rules with `sudo udevadm control --reload-rules && sudo udevadm trigger` and reconnect the controller."
        }
        Component::Bluetooth => {
            "Bluetooth update mode (8087:1024) requires user read/write access to the SCSI generic (/dev/sg*) \
and USB device nodes without running the updater as root or using world-writable permissions. \
Install contrib/linux/70-gulikit-updater.rules to /etc/udev/rules.d/70-gulikit-updater.rules using uaccess:\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"34d3\", ATTR{idProduct}==\"1100\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"8087\", ATTR{idProduct}==\"1024\", TAG+=\"uaccess\"\n\
Then reload rules with `sudo udevadm control --reload-rules && sudo udevadm trigger` and reconnect the controller."
        }
    }
}

/// Least-privilege Linux `udev` setup guidance for `NS35` Switch 2 Dock USB EP0 access.
#[must_use]
pub const fn ns35_permission_guidance() -> &'static str {
    "NS35 Switch 2 Dock update mode (343c:0000 or 1f29:0000) requires user read/write access to \
/dev/bus/usb/BBB/DDD without running the updater as root or using world-writable permissions. \
Add least-privilege uaccess rules in contrib/linux/70-gulikit-updater.rules (installed to \
/etc/udev/rules.d/70-gulikit-updater.rules):\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"343c\", ATTR{idProduct}==\"0000\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"1f29\", ATTR{idProduct}==\"0000\", TAG+=\"uaccess\"\n\
Then reload rules with `sudo udevadm control --reload-rules && sudo udevadm trigger` and reconnect the dock."
}

/// Guidance shown when a Bluetooth update device has no correlated `/dev/sg*` node.
#[must_use]
pub const fn scsi_generic_missing_guidance() -> &'static str {
    "No SCSI generic node (/dev/sg*) was found for the selected Bluetooth update device. \
Ensure the Linux `sg` kernel module is loaded (`sudo modprobe sg`), verify udev rules from \
contrib/linux/70-gulikit-updater.rules are installed to /etc/udev/rules.d/70-gulikit-updater.rules, \
and reconnect the controller."
}

/// Read-only discovery record for a Linux Switch 2 Dock (`NS35`) matching
/// `(0x343C, 0x0000)` (normal app) or `(0x1F29, 0x0000)` (bootloader).
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct LinuxNs35Candidate {
    pub entry_id: u64,
    pub vendor: u16,
    pub product: u16,
    pub bus_num: u8,
    pub dev_num: u8,
    pub dev_path: PathBuf,
    #[serde(default)]
    pub product_string: Option<String>,
}

impl LinuxNs35Candidate {
    /// Convert this NS35 discovery record into a [`NativeCandidate`] for UI and
    /// receipt compatibility without marking it as a mass-storage or Bluetooth target.
    #[must_use]
    pub fn to_native_candidate(&self) -> NativeCandidate {
        NativeCandidate {
            ancestor: self.entry_id,
            generation: self.entry_id,
            main_volume_candidate: false,
            bluetooth_transport_candidate: false,
            observed_profile: true,
            conflicting_model: false,
            usb: Some(UsbIdentity {
                vendor: self.vendor,
                product: self.product,
            }),
            storage_identities: Vec::new(),
            disks: Vec::new(),
            mount: None,
        }
    }
}

/// Enumerate connected Linux USB devices matching NS35 normal (`343C:0000`) or
/// bootloader (`1F29:0000`) IDs from `/sys/bus/usb/devices`.
///
/// # Errors
///
/// Returns an error if `/sys/bus/usb/devices` cannot be enumerated or a matching
/// NS35 device lacks valid `busnum`/`devnum` attributes.
pub fn discover_ns35() -> Result<Vec<LinuxNs35Candidate>, String> {
    discover_ns35_at(Path::new(DEFAULT_USB_SYSFS_ROOT))
}

/// Enumerate connected Linux USB devices matching NS35 normal (`343C:0000`) or
/// bootloader (`1F29:0000`) IDs under `sysfs_usb_root`.
///
/// # Errors
///
/// Returns an error if `sysfs_usb_root` cannot be enumerated or a matching NS35
/// device lacks valid `busnum`/`devnum` attributes.
pub fn discover_ns35_at(sysfs_usb_root: &Path) -> Result<Vec<LinuxNs35Candidate>, String> {
    let entries = sorted_dir_entries(sysfs_usb_root).map_err(|error| {
        format!(
            "Failed to read USB sysfs root {}: {error}",
            sysfs_usb_root.display()
        )
    })?;

    let mut candidates = Vec::new();
    let mut ignored = Vec::new();

    for (name, device_path) in entries {
        if name.contains(':') || !device_path.is_dir() {
            continue;
        }
        let Some((vendor, product)) = read_usb_ids(&name, &device_path, &mut ignored) else {
            continue;
        };
        if (vendor, product) != NS35_NORMAL_VID_PID && (vendor, product) != NS35_BOOTLOADER_VID_PID
        {
            continue;
        }
        let bus_num = read_required_usb_bus_u8(&name, &device_path, "busnum")?;
        let dev_num = read_required_usb_bus_u8(&name, &device_path, "devnum")?;
        let dev_path = PathBuf::from(format!("/dev/bus/usb/{bus_num:03}/{dev_num:03}"));
        let entry_id = fnv1a_64(&[
            b"linux-ns35",
            device_path.as_os_str().as_encoded_bytes(),
            &[bus_num, dev_num],
        ]);
        let product_string = read_optional_field(&device_path, "product", &mut ignored);
        candidates.push(LinuxNs35Candidate {
            entry_id,
            vendor,
            product,
            bus_num,
            dev_num,
            dev_path,
            product_string,
        });
    }

    Ok(candidates)
}

fn read_required_usb_bus_u8(name: &str, device_path: &Path, attr: &str) -> Result<u8, String> {
    let raw = read_sysfs_raw(&device_path.join(attr))?
        .ok_or_else(|| format!("NS35 USB device {name} is missing {attr}"))?;
    let value = raw
        .parse::<u8>()
        .map_err(|_| format!("NS35 USB device {name} has invalid {attr} {raw:?}"))?;
    if value == 0 {
        return Err(format!("NS35 USB device {name} has zero {attr}"));
    }
    Ok(value)
}

/// Find the `/dev/sgN` SCSI generic device node correlated with `ancestor`
/// under `/sys/bus/usb/devices`.
///
/// # Errors
///
/// Returns an error if `/sys/bus/usb/devices` cannot be enumerated, the matching
/// device's `scsi_generic` directory cannot be read, or multiple `/dev/sg*` nodes
/// are attached to the same USB device.
pub fn find_scsi_generic_node(ancestor: u64) -> Result<Option<PathBuf>, String> {
    find_scsi_generic_node_at(Path::new(DEFAULT_USB_SYSFS_ROOT), ancestor)
}

/// Find the `/dev/sgN` SCSI generic device node correlated with `ancestor`
/// under `sysfs_usb_root`.
///
/// Requires a single LUN-0 (`:0`) `scsi_generic/sgN` entry to match the
/// updater's qualified single-LUN Bluetooth contract.
///
/// # Errors
///
/// Returns an error if `sysfs_usb_root` cannot be enumerated, the matching
/// device exposes a non-zero LUN or multiple `/dev/sg*` nodes, or reading
/// `scsi_generic` fails.
pub fn find_scsi_generic_node_at(
    sysfs_usb_root: &Path,
    ancestor: u64,
) -> Result<Option<PathBuf>, String> {
    let entries = sorted_dir_entries(sysfs_usb_root).map_err(|error| {
        format!(
            "Failed to read USB sysfs root {}: {error}",
            sysfs_usb_root.display()
        )
    })?;

    let mut ignored = Vec::new();
    let mut found_device: Option<PathBuf> = None;

    for (name, device_path) in entries {
        if name.contains(':') || !device_path.is_dir() {
            continue;
        }
        let Some((busnum, _devnum, devpath)) = read_session_keys(&name, &device_path, &mut ignored)
        else {
            continue;
        };
        if session_ancestor_id(busnum, &devpath) == ancestor {
            if found_device.is_some() {
                return Err(
                    "Multiple USB sysfs entries matched the selected physical ancestor".into(),
                );
            }
            found_device = Some(device_path);
        }
    }

    let Some(device_path) = found_device else {
        return Ok(None);
    };
    collect_scsi_generic_nodes(&device_path)
}

/// Return `true` if a sysfs SCSI LUN directory name (e.g. `"0:0:0:0"`) identifies LUN 0.
#[must_use]
pub fn is_linux_lun0(lun_name: &str) -> bool {
    lun_name.rsplit(':').next() == Some("0")
}

fn collect_scsi_generic_nodes(device_path: &Path) -> Result<Option<PathBuf>, String> {
    let entries = sorted_dir_entries(device_path).map_err(|error| {
        format!(
            "Failed to enumerate USB device {}: {error}",
            device_path.display()
        )
    })?;

    let mut nodes: Vec<(String, PathBuf)> = Vec::new();
    for (name, path) in entries {
        if !path.is_dir() {
            continue;
        }
        if name.starts_with("host") {
            collect_sg_under_host(&path, &mut nodes)?;
        } else if name.contains(':') {
            let iface_entries = sorted_dir_entries(&path).map_err(|error| {
                format!(
                    "Failed to enumerate USB interface {}: {error}",
                    path.display()
                )
            })?;
            for (child_name, child_path) in iface_entries {
                if child_name.starts_with("host") && child_path.is_dir() {
                    collect_sg_under_host(&child_path, &mut nodes)?;
                }
            }
        }
    }

    match nodes.as_slice() {
        [] => Ok(None),
        [(lun_name, node)] => {
            if !is_linux_lun0(lun_name) {
                return Err(format!(
                    "Selected SCSI generic node {} is on non-zero LUN {lun_name}; only LUN 0 is supported",
                    node.display()
                ));
            }
            Ok(Some(node.clone()))
        }
        many => Err(format!(
            "Selected USB device exposes {} /dev/sg* nodes ({}); only a single LUN-0 device is supported",
            many.len(),
            many.iter()
                .map(|(_, path)| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn collect_sg_under_host(
    host_path: &Path,
    nodes: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let targets = sorted_dir_entries(host_path).map_err(|error| {
        format!(
            "Failed to enumerate SCSI host {}: {error}",
            host_path.display()
        )
    })?;
    for (target_name, target_path) in targets {
        if !target_name.starts_with("target") || !target_path.is_dir() {
            continue;
        }
        let luns = sorted_dir_entries(&target_path).map_err(|error| {
            format!(
                "Failed to enumerate SCSI target {}: {error}",
                target_path.display()
            )
        })?;
        for (lun_name, lun_path) in luns {
            if !lun_name.contains(':') || !lun_path.is_dir() {
                continue;
            }
            let sg_dir = lun_path.join("scsi_generic");
            if !sg_dir.is_dir() {
                continue;
            }
            let sg_entries = sorted_dir_entries(&sg_dir).map_err(|error| {
                format!(
                    "Failed to enumerate SCSI generic directory {}: {error}",
                    sg_dir.display()
                )
            })?;
            for (sg_name, sg_path) in sg_entries {
                if sg_path.is_dir() && is_valid_sg_node_name(&sg_name) {
                    nodes.push((lun_name.clone(), PathBuf::from("/dev").join(sg_name)));
                }
            }
        }
    }
    Ok(())
}

fn is_valid_sg_node_name(name: &str) -> bool {
    name.strip_prefix("sg").is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Validate a Linux block device node basename (e.g. `sda`, `sda1`, `mmcblk0p1`)
/// before resolving `/dev/<name>`.
///
/// # Errors
///
/// Returns an error if `name` is empty, starts with `.`, or contains path
/// separators or unexpected characters.
pub fn validate_linux_block_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.starts_with('.')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err("Invalid correlated Linux block device identifier".into());
    }
    Ok(())
}

/// Validate that a fresh discovery snapshot still identifies the bound transport
/// attachment without ambiguity or incomplete enumeration.
///
/// # Errors
///
/// Returns an error if discovery is incomplete, ambiguous, or points to a
/// different physical ancestor or generation.
pub fn validate_transport_snapshot(
    snapshot: &Snapshot,
    target: &NativeCandidate,
    component: Component,
) -> Result<(), String> {
    let selected = Discovery::select_from(
        snapshot.candidates.iter().map(NativeCandidate::core),
        !snapshot.incomplete.is_empty(),
        true,
        component,
    )
    .map_err(|error| error.to_string())?;
    if selected.ancestor != target.ancestor || selected.generation != target.generation {
        return Err("Transport attachment changed".into());
    }
    Ok(())
}

/// Build a [`CompletionObservation`] by comparing `snapshot` against `target`.
#[must_use]
pub fn observe_completion(target: &NativeCandidate, snapshot: &Snapshot) -> CompletionObservation {
    let selected_candidate = snapshot
        .candidates
        .iter()
        .find(|candidate| candidate.ancestor == target.ancestor);
    let selected_present = selected_candidate.is_some();
    let generation_changed =
        selected_candidate.is_some_and(|candidate| candidate.generation != target.generation);
    let other_candidate_present = snapshot
        .candidates
        .iter()
        .any(|candidate| candidate.ancestor != target.ancestor);
    CompletionObservation {
        selected_present,
        other_candidate_present,
        discovery_complete: snapshot.incomplete.is_empty(),
        usb_events: u64::from(!selected_present || generation_changed),
        usb_arrivals: u64::from(generation_changed),
    }
}

/// Linux `SG_IO` ioctl request code (`<scsi/sg.h>`).
pub const SG_IO: u32 = 0x2285;
/// Linux `sg_io_hdr_t.interface_id` required value (`'S'`).
pub const SG_INTERFACE_ID: i32 = b'S' as i32;
/// Linux `SG_DXFER_TO_DEV` transfer direction.
pub const SG_DXFER_TO_DEV: i32 = -2;
/// Linux `SG_DXFER_FROM_DEV` transfer direction.
pub const SG_DXFER_FROM_DEV: i32 = -3;
/// Default per-command `SG_IO` timeout in milliseconds.
pub const SG_DEFAULT_TIMEOUT_MS: u32 = 5_000;
/// Default sense buffer size in bytes for `SG_IO` commands.
pub const SG_SENSE_BUFFER_LEN: usize = 32;
/// Linux SCSI `DRIVER_SENSE` status value reported alongside `CHECK CONDITION`.
pub const SG_DRIVER_SENSE: u16 = 0x08;
/// SCSI `GOOD` status byte.
pub const SG_SCSI_STATUS_GOOD: u8 = 0x00;
/// SCSI `CHECK CONDITION` status byte.
pub const SG_SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;

/// `#[repr(C)]` layout matching Linux `<scsi/sg.h>` `sg_io_hdr_t` on both 64-bit
/// (88 bytes) and 32-bit (64 bytes) targets.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SgIoRequest {
    pub interface_id: i32,
    pub dxfer_direction: i32,
    pub cmd_len: u8,
    pub mx_sb_len: u8,
    pub iovec_count: u16,
    pub dxfer_len: u32,
    pub dxferp: *mut c_void,
    pub cmdp: *const u8,
    pub sbp: *mut u8,
    pub timeout: u32,
    pub flags: u32,
    pub pack_id: i32,
    pub usr_ptr: *mut c_void,
    pub status: u8,
    pub masked_status: u8,
    pub msg_status: u8,
    pub sb_len_wr: u8,
    pub host_status: u16,
    pub driver_status: u16,
    pub resid: i32,
    pub duration: u32,
    pub info: u32,
}

impl Default for SgIoRequest {
    fn default() -> Self {
        Self {
            interface_id: SG_INTERFACE_ID,
            dxfer_direction: 0,
            cmd_len: 0,
            mx_sb_len: 0,
            iovec_count: 0,
            dxfer_len: 0,
            dxferp: std::ptr::null_mut(),
            cmdp: std::ptr::null(),
            sbp: std::ptr::null_mut(),
            timeout: SG_DEFAULT_TIMEOUT_MS,
            flags: 0,
            pack_id: 0,
            usr_ptr: std::ptr::null_mut(),
            status: 0,
            masked_status: 0,
            msg_status: 0,
            sb_len_wr: 0,
            host_status: 0,
            driver_status: 0,
            resid: 0,
            duration: 0,
            info: 0,
        }
    }
}

impl SgIoRequest {
    /// Construct a validated `SG_IO` request header pointing at caller-owned buffers.
    ///
    /// Callers must keep `cmdp`, `dxferp`, and `sbp` alive and properly aligned for
    /// the duration of the `ioctl(fd, SG_IO, &mut hdr)` call.
    ///
    /// # Errors
    ///
    /// Returns an error if `dxfer_direction` is unsupported, `cmd_len` is not in
    /// `1..=16`, or buffer lengths exceed their C field ranges.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        dxfer_direction: i32,
        cmdp: *const u8,
        cmd_len: usize,
        dxferp: *mut c_void,
        dxfer_len: usize,
        sbp: *mut u8,
        mx_sb_len: usize,
        timeout_ms: u32,
    ) -> Result<Self, String> {
        if dxfer_direction != SG_DXFER_TO_DEV && dxfer_direction != SG_DXFER_FROM_DEV {
            return Err(format!("Unsupported SG_IO direction {dxfer_direction}"));
        }
        if !(1..=16).contains(&cmd_len) {
            return Err(format!("SCSI CDB length {cmd_len} must be in 1..=16"));
        }
        let cmd_len_u8 =
            u8::try_from(cmd_len).map_err(|_| "SCSI CDB length exceeds u8".to_owned())?;
        let dxfer_len_u32 =
            u32::try_from(dxfer_len).map_err(|_| "SG_IO transfer length exceeds u32".to_owned())?;
        let mx_sb_len_u8 =
            u8::try_from(mx_sb_len).map_err(|_| "SG_IO sense length exceeds u8".to_owned())?;
        Ok(Self {
            interface_id: SG_INTERFACE_ID,
            dxfer_direction,
            cmd_len: cmd_len_u8,
            mx_sb_len: mx_sb_len_u8,
            dxfer_len: dxfer_len_u32,
            dxferp,
            cmdp,
            sbp,
            timeout: timeout_ms.max(1),
            ..Self::default()
        })
    }
}

/// Evaluate a completed `SG_IO` header and optional sense buffer, returning
/// the actual number of transferred bytes on success.
///
/// # Errors
///
/// Returns a contextual error including `status`, `host_status`, `driver_status`,
/// decoded SCSI sense fields (when available), or invalid residual counts.
pub fn evaluate_sg_io_result(
    hdr: &SgIoRequest,
    dxfer_len: usize,
    sense_buf: &[u8],
) -> Result<usize, String> {
    if hdr.status != SG_SCSI_STATUS_GOOD || hdr.host_status != 0 || hdr.driver_status != 0 {
        let mut detail = format!(
            "SG_IO failed: status=0x{:02x} host_status=0x{:04x} driver_status=0x{:04x} sb_len_wr={} resid={}",
            hdr.status, hdr.host_status, hdr.driver_status, hdr.sb_len_wr, hdr.resid
        );
        if hdr.sb_len_wr > 0 {
            use std::fmt::Write as _;
            let len = usize::from(hdr.sb_len_wr).min(sense_buf.len());
            let raw_sense = &sense_buf[..len];
            match decode_sense(raw_sense) {
                Ok(sense) => {
                    let _ = write!(
                        detail,
                        "; sense format={:?} deferred={} key=0x{:x} asc=0x{:02x} ascq=0x{:02x} truncated={}",
                        sense.format,
                        sense.deferred,
                        sense.key,
                        sense.asc,
                        sense.ascq,
                        sense.truncated
                    );
                }
                Err(error) => {
                    let _ = write!(
                        detail,
                        "; sense_decode_error={error}; sense={raw_sense:02x?}"
                    );
                }
            }
        }
        return Err(detail);
    }
    let resid = usize::try_from(hdr.resid)
        .map_err(|_| format!("SG_IO reported negative residual count {}", hdr.resid))?;
    dxfer_len
        .checked_sub(resid)
        .ok_or_else(|| format!("SG_IO residual count {resid} exceeds requested length {dxfer_len}"))
}

/// Compute the Linux `USBDEVFS_CONTROL` (`_IOWR('U', 0, usbdevfs_ctrltransfer)`)
/// ioctl number for `struct_size` on the current target architecture.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub const fn usbdevfs_control_ioctl(struct_size: usize) -> u32 {
    let nr = 0_u32;
    let ty = b'U' as u32;
    if cfg!(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "sparc",
        target_arch = "sparc64"
    )) {
        // _IOC_READ (2) | _IOC_WRITE (4) = 6, _IOC_DIRSHIFT = 29, 13-bit size field
        (6_u32 << 29) | (((struct_size as u32) & 0x1fff) << 16) | (ty << 8) | nr
    } else {
        // _IOC_WRITE (1) | _IOC_READ (2) = 3, _IOC_DIRSHIFT = 30, 14-bit size field
        (3_u32 << 30) | (((struct_size as u32) & 0x3fff) << 16) | (ty << 8) | nr
    }
}

/// `USBDEVFS_CONTROL` ioctl number matching [`UsbDevFsCtrlTransfer`] on this target.
pub const USBDEVFS_CONTROL: u32 =
    usbdevfs_control_ioctl(std::mem::size_of::<UsbDevFsCtrlTransfer>());

/// `#[repr(C)]` layout matching Linux `<linux/usbdevice_fs.h>` `usbdevfs_ctrltransfer`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UsbDevFsCtrlTransfer {
    pub request_type: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
    pub timeout: u32,
    pub data: *mut c_void,
}

impl UsbDevFsCtrlTransfer {
    /// Construct a validated `USBDEVFS_CONTROL` request structure.
    ///
    /// Callers must keep `data` valid and properly sized (`length` bytes) for the
    /// duration of the `ioctl(fd, USBDEVFS_CONTROL, &mut ctrl)` call.
    ///
    /// # Errors
    ///
    /// Returns an error if `length` exceeds `u16::MAX`.
    pub fn build(
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: *mut c_void,
        length: usize,
        timeout: Duration,
    ) -> Result<Self, String> {
        let length_u16 = u16::try_from(length)
            .map_err(|_| format!("EP0 control transfer length {length} exceeds u16::MAX"))?;
        Ok(Self {
            request_type,
            request,
            value,
            index,
            length: length_u16,
            timeout: timeout_to_ms(timeout),
            data,
        })
    }
}

/// Convert a [`Duration`] to a strictly positive millisecond timeout for Linux ioctls.
#[must_use]
pub fn timeout_to_ms(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis())
        .unwrap_or(u32::MAX)
        .max(1)
}

#[cfg(target_os = "linux")]
mod linux_errno {
    pub const EPERM: i32 = nix::libc::EPERM;
    pub const ENOENT: i32 = nix::libc::ENOENT;
    pub const EACCES: i32 = nix::libc::EACCES;
    pub const ENODEV: i32 = nix::libc::ENODEV;
    pub const EPIPE: i32 = nix::libc::EPIPE;
    pub const ECONNRESET: i32 = nix::libc::ECONNRESET;
    pub const ESHUTDOWN: i32 = nix::libc::ESHUTDOWN;
    pub const ETIMEDOUT: i32 = nix::libc::ETIMEDOUT;
}

#[cfg(not(target_os = "linux"))]
mod linux_errno {
    // Canonical Linux asm-generic errno values so classification stays unit-testable on macOS/Windows.
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const EACCES: i32 = 13;
    pub const ENODEV: i32 = 19;
    pub const EPIPE: i32 = 32;
    pub const ECONNRESET: i32 = 104;
    pub const ESHUTDOWN: i32 = 108;
    pub const ETIMEDOUT: i32 = 110;
}

/// Return `true` when `errno` represents a Linux permission denial (`EACCES` or `EPERM`).
#[must_use]
pub const fn is_linux_permission_errno(errno: i32) -> bool {
    matches!(errno, linux_errno::EACCES | linux_errno::EPERM)
}

/// Classify a Linux `errno` from `USBDEVFS_CONTROL` into [`Ns35IoErrorKind`].
#[must_use]
pub const fn classify_linux_usb_errno(errno: i32) -> Ns35IoErrorKind {
    match errno {
        linux_errno::ETIMEDOUT => Ns35IoErrorKind::Timeout,
        linux_errno::ENODEV
        | linux_errno::ESHUTDOWN
        | linux_errno::ECONNRESET
        | linux_errno::ENOENT => Ns35IoErrorKind::Disconnected,
        linux_errno::EPIPE => Ns35IoErrorKind::Stall,
        _ => Ns35IoErrorKind::Other,
    }
}

/// Format an actionable error message for a Linux `errno` returned by USB EP0 access.
#[must_use]
pub fn format_linux_usb_errno(errno: i32, operation: &str) -> String {
    if is_linux_permission_errno(errno) {
        return format!(
            "{operation} failed with permission error (errno {errno}). {}",
            ns35_permission_guidance()
        );
    }
    let label = match errno {
        linux_errno::ETIMEDOUT => "ETIMEDOUT",
        linux_errno::ENODEV => "ENODEV",
        linux_errno::ESHUTDOWN => "ESHUTDOWN",
        linux_errno::ECONNRESET => "ECONNRESET",
        linux_errno::ENOENT => "ENOENT",
        linux_errno::EPIPE => "EPIPE",
        _ => "errno",
    };
    format!(
        "{operation} failed ({label}={errno}): {}",
        std::io::Error::from_raw_os_error(errno)
    )
}

fn inspect_usb_device(
    name: &str,
    device_path: &Path,
    mounts: &[MountEntry],
    candidates: &mut Vec<NativeCandidate>,
    incomplete: &mut Vec<String>,
) {
    let Some((vendor, product)) = read_usb_ids(name, device_path, incomplete) else {
        return;
    };
    let usb = UsbIdentity { vendor, product };
    let known_component = if usb.matches_update_mode(Component::Main) {
        Some(Component::Main)
    } else if usb.matches_update_mode(Component::Bluetooth) {
        Some(Component::Bluetooth)
    } else {
        None
    };

    if known_component.is_none() {
        // Non-standard update VID:PIDs (e.g. GuliKit BT, GuliKitPC05, GuliKit DG3,
        // GuliKit NS36) are matched only when backed by GULI/Disk SCSI identity or a
        // documented GuliKit update volume label. Probe privately so unrelated USB
        // hubs, peripherals, and flash drives never pollute `incomplete`.
        let mut probe_incomplete = Vec::new();
        let mut probe_storage = Vec::new();
        let mut probe_disks = Vec::new();
        let mut probe_mount = None;
        let probe_ancestor = fnv1a_64(&[b"linux-usb-probe", name.as_bytes()]);
        collect_scsi_and_block(
            device_path,
            probe_ancestor,
            mounts,
            &mut probe_storage,
            &mut probe_disks,
            &mut probe_mount,
            &mut probe_incomplete,
        );
        let has_guli_disk = probe_storage.iter().any(is_guli_disk_storage_profile);
        let has_update_label = probe_disks.iter().any(|disk| {
            disk.volume_label
                .as_deref()
                .is_some_and(is_gulikit_update_volume_label)
        });
        if !has_guli_disk && !has_update_label {
            return;
        }
    }

    let component = known_component.unwrap_or(Component::Main);

    let Some((busnum, devnum, devpath)) = read_session_keys(name, device_path, incomplete) else {
        return;
    };

    let manufacturer = read_optional_field(device_path, "manufacturer", incomplete);
    let product_name = read_optional_field(device_path, "product", incomplete);
    if !check_configuration_value(name, device_path, incomplete) {
        return;
    }

    let ancestor = session_ancestor_id(busnum, &devpath);
    let generation = session_generation_id(busnum, devnum, &devpath);

    let (has_interface_descriptors, has_bot_interface) =
        inspect_usb_interfaces(device_path, incomplete);

    let mut storage_identities = Vec::new();
    let mut disks = Vec::new();
    let mut mount = None;

    collect_scsi_and_block(
        device_path,
        ancestor,
        mounts,
        &mut storage_identities,
        &mut disks,
        &mut mount,
        incomplete,
    );

    disks.sort();
    storage_identities.sort();

    let conflicting_model = has_conflicting_model(
        manufacturer.as_deref(),
        product_name.as_deref(),
        &storage_identities,
    );
    let has_guli_disk = storage_identities.iter().any(is_guli_disk_storage_profile);
    let observed_profile = match component {
        Component::Main => usb.matches_update_mode(Component::Main) || has_guli_disk,
        Component::Bluetooth => storage_identities.iter().any(is_bluetooth_storage_profile),
    };
    let bluetooth_transport_candidate =
        component == Component::Bluetooth && (!has_interface_descriptors || has_bot_interface);
    let main_volume_candidate = if known_component.is_none() {
        disks.iter().any(|disk| {
            !disk.mount.as_os_str().is_empty()
                && disk
                    .volume_label
                    .as_deref()
                    .is_some_and(is_gulikit_update_volume_label)
        }) || (has_guli_disk && mount.is_some())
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
        usb: Some(usb),
        storage_identities,
        disks,
        mount,
    });
}

fn read_usb_ids(
    name: &str,
    device_path: &Path,
    incomplete: &mut Vec<String>,
) -> Option<(u16, u16)> {
    let vendor_raw = match read_sysfs_raw(&device_path.join("idVendor")) {
        Ok(Some(value)) => value,
        Ok(None) => return None,
        Err(error) => {
            incomplete.push(error);
            return None;
        }
    };
    let product_raw = match read_sysfs_raw(&device_path.join("idProduct")) {
        Ok(Some(value)) => value,
        Ok(None) => return None,
        Err(error) => {
            incomplete.push(error);
            return None;
        }
    };
    let Some(vendor) = parse_hex_u16(&vendor_raw) else {
        incomplete.push(format!(
            "USB device {name} has invalid idVendor {vendor_raw:?}"
        ));
        return None;
    };
    let Some(product) = parse_hex_u16(&product_raw) else {
        incomplete.push(format!(
            "USB device {name} has invalid idProduct {product_raw:?}"
        ));
        return None;
    };
    Some((vendor, product))
}

fn read_session_keys(
    name: &str,
    device_path: &Path,
    incomplete: &mut Vec<String>,
) -> Option<(u64, u64, String)> {
    let busnum = read_required_u64(name, device_path, "busnum", incomplete)?;
    let devnum = read_required_u64(name, device_path, "devnum", incomplete)?;
    let devpath = match read_sysfs_raw(&device_path.join("devpath")) {
        Ok(Some(value)) if !value.is_empty() => value,
        Ok(_) => {
            incomplete.push(format!("USB device {name} is missing devpath"));
            return None;
        }
        Err(error) => {
            incomplete.push(error);
            return None;
        }
    };
    Some((busnum, devnum, devpath))
}

fn read_required_u64(
    name: &str,
    device_path: &Path,
    attr: &str,
    incomplete: &mut Vec<String>,
) -> Option<u64> {
    match read_sysfs_raw(&device_path.join(attr)) {
        Ok(Some(value)) => {
            if let Ok(parsed) = value.parse::<u64>() {
                Some(parsed)
            } else {
                incomplete.push(format!("USB device {name} has invalid {attr} {value:?}"));
                None
            }
        }
        Ok(None) => {
            incomplete.push(format!("USB device {name} is missing {attr}"));
            None
        }
        Err(error) => {
            incomplete.push(error);
            None
        }
    }
}

fn read_optional_field(dir: &Path, attr: &str, incomplete: &mut Vec<String>) -> Option<String> {
    match read_sysfs_raw(&dir.join(attr)) {
        Ok(Some(value)) if !value.is_empty() => Some(value),
        Ok(_) => None,
        Err(error) => {
            incomplete.push(error);
            None
        }
    }
}

fn check_configuration_value(name: &str, device_path: &Path, incomplete: &mut Vec<String>) -> bool {
    match read_sysfs_raw(&device_path.join("bConfigurationValue")) {
        Ok(None) => true,
        Ok(Some(value)) => {
            let valid = value.parse::<u8>().is_ok_and(|config| config > 0);
            if !valid {
                incomplete.push(format!(
                    "USB device {name} is unconfigured or has invalid bConfigurationValue {value:?}"
                ));
            }
            valid
        }
        Err(error) => {
            incomplete.push(error);
            false
        }
    }
}

fn inspect_usb_interfaces(device_path: &Path, incomplete: &mut Vec<String>) -> (bool, bool) {
    let Ok(entries) = sorted_dir_entries(device_path) else {
        incomplete.push(format!(
            "Failed to enumerate USB interfaces under {}",
            device_path.display()
        ));
        return (false, false);
    };

    let mut has_descriptors = false;
    let mut has_bot = false;

    for (name, path) in entries {
        if !name.contains(':') || !path.is_dir() {
            continue;
        }
        let Ok(Some(class_raw)) = read_sysfs_raw(&path.join("bInterfaceClass")) else {
            continue;
        };
        has_descriptors = true;
        let Some(class) = parse_hex_u8(&class_raw) else {
            incomplete.push(format!(
                "USB interface {name} has invalid bInterfaceClass {class_raw:?}"
            ));
            continue;
        };
        let subclass = match read_sysfs_raw(&path.join("bInterfaceSubClass")) {
            Ok(Some(raw)) => parse_hex_u8(&raw),
            Ok(None) => None,
            Err(error) => {
                incomplete.push(error);
                None
            }
        };
        let protocol = match read_sysfs_raw(&path.join("bInterfaceProtocol")) {
            Ok(Some(raw)) => parse_hex_u8(&raw),
            Ok(None) => None,
            Err(error) => {
                incomplete.push(error);
                None
            }
        };
        if class == USB_CLASS_MASS_STORAGE
            && subclass == Some(USB_SUBCLASS_SCSI_TRANSPARENT)
            && protocol == Some(USB_PROTOCOL_BULK_ONLY_TRANSPORT)
        {
            has_bot = true;
        }
    }

    (has_descriptors, has_bot)
}

fn collect_scsi_and_block(
    device_path: &Path,
    ancestor: u64,
    mounts: &[MountEntry],
    storage_identities: &mut Vec<StorageIdentity>,
    disks: &mut Vec<Disk>,
    mount: &mut Option<PathBuf>,
    incomplete: &mut Vec<String>,
) {
    let Ok(entries) = sorted_dir_entries(device_path) else {
        return;
    };

    for (name, path) in entries {
        if !path.is_dir() {
            continue;
        }
        if name.starts_with("host") {
            collect_scsi_host(
                &path,
                ancestor,
                mounts,
                storage_identities,
                disks,
                mount,
                incomplete,
            );
        } else if name.contains(':') {
            // Real Linux sysfs places `host*` under the USB interface directory (`1-1:1.0/host0`).
            let Ok(iface_entries) = sorted_dir_entries(&path) else {
                incomplete.push(format!(
                    "Failed to enumerate USB interface children under {}",
                    path.display()
                ));
                continue;
            };
            for (child_name, child_path) in iface_entries {
                if child_name.starts_with("host") && child_path.is_dir() {
                    collect_scsi_host(
                        &child_path,
                        ancestor,
                        mounts,
                        storage_identities,
                        disks,
                        mount,
                        incomplete,
                    );
                }
            }
        }
    }
}

fn collect_scsi_host(
    host_path: &Path,
    ancestor: u64,
    mounts: &[MountEntry],
    storage_identities: &mut Vec<StorageIdentity>,
    disks: &mut Vec<Disk>,
    mount: &mut Option<PathBuf>,
    incomplete: &mut Vec<String>,
) {
    let Ok(targets) = sorted_dir_entries(host_path) else {
        incomplete.push(format!(
            "Failed to enumerate SCSI host {}",
            host_path.display()
        ));
        return;
    };

    for (target_name, target_path) in targets {
        if !target_name.starts_with("target") || !target_path.is_dir() {
            continue;
        }
        let Ok(luns) = sorted_dir_entries(&target_path) else {
            incomplete.push(format!(
                "Failed to enumerate SCSI target {}",
                target_path.display()
            ));
            continue;
        };
        for (lun_name, lun_path) in luns {
            if !lun_name.contains(':') || !lun_path.is_dir() {
                continue;
            }
            let vendor = read_optional_field(&lun_path, "vendor", incomplete);
            let product = read_optional_field(&lun_path, "model", incomplete);
            let revision = read_optional_field(&lun_path, "rev", incomplete);
            let entry = fnv1a_64(&[
                b"linux-scsi-lun",
                &ancestor.to_le_bytes(),
                lun_name.as_bytes(),
            ]);
            storage_identities.push(StorageIdentity {
                entry,
                vendor,
                product,
                revision,
            });

            let block_dir = lun_path.join("block");
            if block_dir.is_dir() {
                collect_block_devices(&block_dir, mounts, disks, mount, incomplete);
            }
        }
    }
}

fn collect_block_devices(
    block_dir: &Path,
    mounts: &[MountEntry],
    disks: &mut Vec<Disk>,
    mount: &mut Option<PathBuf>,
    incomplete: &mut Vec<String>,
) {
    let Ok(entries) = sorted_dir_entries(block_dir) else {
        incomplete.push(format!(
            "Failed to enumerate block devices under {}",
            block_dir.display()
        ));
        return;
    };

    for (disk_name, disk_path) in entries {
        if !disk_path.is_dir() {
            continue;
        }
        record_block_node(&disk_name, &disk_path, mounts, disks, mount, incomplete);

        let Ok(children) = sorted_dir_entries(&disk_path) else {
            incomplete.push(format!(
                "Failed to enumerate block partitions under {}",
                disk_path.display()
            ));
            continue;
        };
        for (child_name, child_path) in children {
            if child_path.is_dir() && is_partition_dir(&disk_name, &child_name, &child_path) {
                record_block_node(&child_name, &child_path, mounts, disks, mount, incomplete);
            }
        }
    }
}

fn volume_label_from_mount(mount_point: &Path) -> Option<String> {
    mount_point
        .file_name()
        .and_then(|value| value.to_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn record_block_node(
    bsd_name: &str,
    sysfs_path: &Path,
    mounts: &[MountEntry],
    disks: &mut Vec<Disk>,
    candidate_mount: &mut Option<PathBuf>,
    incomplete: &mut Vec<String>,
) {
    let sysfs_ro = match read_sysfs_raw(&sysfs_path.join("ro")) {
        Ok(Some(value)) => value == "1",
        Ok(None) => false,
        Err(error) => {
            incomplete.push(error);
            true
        }
    };

    let matched_mounts: Vec<&MountEntry> = mounts
        .iter()
        .filter(|entry| entry.device.strip_prefix("/dev/") == Some(bsd_name))
        .collect();

    if matched_mounts.is_empty() {
        disks.push(Disk {
            bsd: bsd_name.to_owned(),
            mount: PathBuf::new(),
            writable: false,
            volume_label: None,
        });
        return;
    }

    for entry in matched_mounts {
        if candidate_mount.is_some() {
            incomplete.push("Candidate has multiple mounted volumes".to_owned());
        } else {
            *candidate_mount = Some(entry.mount_point.clone());
        }
        disks.push(Disk {
            bsd: bsd_name.to_owned(),
            mount: entry.mount_point.clone(),
            writable: entry.writable && !sysfs_ro,
            volume_label: volume_label_from_mount(&entry.mount_point),
        });
    }
}

fn is_partition_dir(disk_name: &str, child_name: &str, child_path: &Path) -> bool {
    if child_path.join("partition").is_file() {
        return true;
    }
    let Some(suffix) = child_name.strip_prefix(disk_name) else {
        return false;
    };
    if suffix.is_empty() {
        return false;
    }
    if suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    suffix.strip_prefix('p').is_some_and(|digits| {
        !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

fn session_ancestor_id(busnum: u64, devpath: &str) -> u64 {
    fnv1a_64(&[
        b"linux-usb-ancestor",
        &busnum.to_le_bytes(),
        devpath.as_bytes(),
    ])
}

fn session_generation_id(busnum: u64, devnum: u64, devpath: &str) -> u64 {
    fnv1a_64(&[
        b"linux-usb-generation",
        &busnum.to_le_bytes(),
        &devnum.to_le_bytes(),
        devpath.as_bytes(),
    ])
}

fn sorted_dir_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, std::io::Error> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            entries.push((name.to_owned(), entry.path()));
        }
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(entries)
}

fn read_sysfs_raw(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(raw) => Ok(Some(raw.trim().to_owned())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("Failed to read {}: {error}", path.display())),
    }
}

fn parse_hex_u16(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u16::from_str_radix(hex, 16).ok()
}

fn parse_hex_u8(raw: &str) -> Option<u8> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u8::from_str_radix(hex, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::AutoDetectSnapshot;
    #[cfg(unix)]
    use crate::discovery::DetectedAttachment;

    fn write_attr(dir: &Path, name: &str, value: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(name), format!("{value}\n")).unwrap();
    }

    struct UsbFixture<'a> {
        dir_name: &'a str,
        vid: &'a str,
        pid: &'a str,
        busnum: &'a str,
        devnum: &'a str,
        devpath: &'a str,
        manufacturer: Option<&'a str>,
        product: Option<&'a str>,
        config_value: Option<&'a str>,
    }

    fn create_usb_device(root: &Path, spec: &UsbFixture<'_>) -> PathBuf {
        let dev = root.join(spec.dir_name);
        write_attr(&dev, "idVendor", spec.vid);
        write_attr(&dev, "idProduct", spec.pid);
        write_attr(&dev, "busnum", spec.busnum);
        write_attr(&dev, "devnum", spec.devnum);
        write_attr(&dev, "devpath", spec.devpath);
        if let Some(manufacturer) = spec.manufacturer {
            write_attr(&dev, "manufacturer", manufacturer);
        }
        if let Some(product) = spec.product {
            write_attr(&dev, "product", product);
        }
        if let Some(config) = spec.config_value {
            write_attr(&dev, "bConfigurationValue", config);
        }
        dev
    }

    #[cfg(unix)]
    fn add_bot_interface(device_dir: &Path, iface_name: &str) -> PathBuf {
        let iface = device_dir.join(iface_name);
        write_attr(&iface, "bInterfaceClass", "08");
        write_attr(&iface, "bInterfaceSubClass", "06");
        write_attr(&iface, "bInterfaceProtocol", "50");
        iface
    }

    #[cfg(unix)]
    fn add_scsi_lun(
        parent: &Path,
        host: &str,
        target: &str,
        lun: &str,
        vendor: &str,
        model: &str,
        rev: &str,
    ) -> PathBuf {
        let lun_dir = parent.join(host).join(target).join(lun);
        write_attr(&lun_dir, "vendor", vendor);
        write_attr(&lun_dir, "model", model);
        write_attr(&lun_dir, "rev", rev);
        lun_dir
    }

    fn write_mounts(dir: &Path, content: &str) -> PathBuf {
        let path = dir.join("mounts");
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn proc_mounts_unescapes_octal_sequences_and_parses_options() {
        let content = "\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0
/dev/sda1 /run/media/mjc/GuliKit\\040Drive vfat rw,nosuid,nodev,relatime,uid=1000 0 0
/dev/sdb /mnt/tab\\011nl\\012bs\\134dir vfat ro,relatime 0 0
";
        let entries = parse_proc_mounts(content);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[1].device, "/dev/sda1");
        assert_eq!(
            entries[1].mount_point,
            PathBuf::from("/run/media/mjc/GuliKit Drive")
        );
        assert_eq!(entries[1].fs_type, "vfat");
        assert!(entries[1].writable);

        assert_eq!(entries[2].device, "/dev/sdb");
        assert_eq!(
            entries[2].mount_point,
            PathBuf::from("/mnt/tab\tnl\nbs\\dir")
        );
        assert!(!entries[2].writable);
        assert_eq!(unescape_proc_mount_field("plain\\134040"), "plain\\040");
    }

    // Synthetic Linux sysfs directory names (`1-2:1.0`, `target0:0:0`, `0:0:0:0`)
    // contain colons, which are invalid path characters on Windows NTFS.
    #[cfg(unix)]
    #[test]
    fn single_main_device_with_rw_and_escaped_mount_is_ready_and_selectable() {
        for mount_line in [
            "/dev/sda1 /media/user/GuliKit vfat rw,nosuid,nodev 0 0\n",
            "/dev/sda1 /run/media/mjc/GuliKit\\040Drive vfat rw,nosuid,nodev 0 0\n",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let usb_root = tmp.path().join("usb");
            let dev = create_usb_device(
                &usb_root,
                &UsbFixture {
                    dir_name: "1-2",
                    vid: "34d3",
                    pid: "1100",
                    busnum: "1",
                    devnum: "7",
                    devpath: "2",
                    manufacturer: Some("GuliKit"),
                    product: Some("NS39 Controller"),
                    config_value: Some("1"),
                },
            );
            // Interface symlink at USB root must be skipped during device walk.
            let root_iface = usb_root.join("1-2:1.0");
            write_attr(&root_iface, "bInterfaceClass", "08");

            let iface = add_bot_interface(&dev, "1-2:1.0");
            let lun = add_scsi_lun(
                &iface,
                "host0",
                "target0:0:0",
                "0:0:0:0",
                "GuliKit ",
                "Updater ",
                "1.00",
            );
            let sda = lun.join("block/sda");
            fs::create_dir_all(sda.join("queue")).unwrap();
            fs::create_dir_all(sda.join("power")).unwrap();
            let sda1 = sda.join("sda1");
            write_attr(&sda1, "partition", "1");
            write_attr(&sda1, "ro", "0");

            let mounts_path = write_mounts(tmp.path(), mount_line);
            let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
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
            assert_eq!(selected.ancestor, candidate.ancestor);
            assert!(selected.main_volume_candidate);
            assert!(!selected.bluetooth_transport_candidate);
            assert!(selected.observed_profile);
            assert!(selected.disks.iter().any(|d| d.bsd == "sda1" && d.writable));
            assert!(
                !selected
                    .disks
                    .iter()
                    .any(|d| d.bsd == "queue" || d.bsd == "power")
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn main_device_before_mount_settles_reports_mounting_main() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        let dev = create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "3-1",
                vid: "34d3",
                pid: "1100",
                busnum: "3",
                devnum: "4",
                devpath: "1",
                manufacturer: Some("GuliKit"),
                product: Some("Updater"),
                config_value: Some("1"),
            },
        );
        let iface = add_bot_interface(&dev, "3-1:1.0");
        let lun = add_scsi_lun(
            &iface,
            "host2",
            "target2:0:0",
            "2:0:0:0",
            "GuliKit",
            "Updater",
            "1.00",
        );
        write_attr(&lun.join("block/sdb"), "ro", "0");

        let mounts_path = write_mounts(tmp.path(), "proc /proc proc rw 0 0\n");
        let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
        assert_eq!(snapshot.auto_detect(), AutoDetectSnapshot::MountingMain);
        assert!(snapshot.select(false, Component::Main).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn single_bluetooth_device_without_disks_is_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        let dev = create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-4",
                vid: "8087",
                pid: "1024",
                busnum: "1",
                devnum: "12",
                devpath: "4",
                manufacturer: Some("Actions"),
                product: Some("Gamepad Updater"),
                config_value: Some("1"),
            },
        );
        let iface = add_bot_interface(&dev, "1-4:1.0");
        add_scsi_lun(
            &iface,
            "host1",
            "target1:0:0",
            "1:0:0:0",
            "Gamepad ",
            "Updater         ",
            "1.00",
        );

        let mounts_path = write_mounts(tmp.path(), "");
        let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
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

    #[cfg(unix)]
    #[test]
    fn two_simultaneous_update_devices_are_ambiguous_and_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");

        let main_dev = create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-1",
                vid: "34d3",
                pid: "1100",
                busnum: "1",
                devnum: "2",
                devpath: "1",
                manufacturer: Some("GuliKit"),
                product: Some("NS39"),
                config_value: Some("1"),
            },
        );
        let main_lun = add_scsi_lun(
            &main_dev,
            "host0",
            "target0:0:0",
            "0:0:0:0",
            "GuliKit",
            "Updater",
            "1.00",
        );
        fs::create_dir_all(main_lun.join("block/sda")).unwrap();

        let bt_dev = create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-2",
                vid: "8087",
                pid: "1024",
                busnum: "1",
                devnum: "3",
                devpath: "2",
                manufacturer: None,
                product: None,
                config_value: Some("1"),
            },
        );
        let bt_iface = add_bot_interface(&bt_dev, "1-2:1.0");
        add_scsi_lun(
            &bt_iface,
            "host1",
            "target1:0:0",
            "1:0:0:0",
            "Gamepad",
            "Updater",
            "1.00",
        );

        let mounts_path = write_mounts(tmp.path(), "/dev/sda /media/user/GuliKit vfat rw 0 0\n");
        let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
        assert_eq!(snapshot.candidates.len(), 2);
        assert_eq!(snapshot.auto_detect(), AutoDetectSnapshot::Ambiguous);

        let err = snapshot.select(false, Component::Main).unwrap_err();
        assert!(err.contains("More than one device"), "{err}");
        let err_bt = snapshot.select(false, Component::Bluetooth).unwrap_err();
        assert!(err_bt.contains("More than one device"), "{err_bt}");
    }

    #[cfg(unix)]
    #[test]
    fn read_only_mount_sets_disk_writable_false() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        let dev = create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "2-1",
                vid: "34d3",
                pid: "1100",
                busnum: "2",
                devnum: "5",
                devpath: "1",
                manufacturer: Some("GuliKit"),
                product: Some("NS39"),
                config_value: Some("1"),
            },
        );
        let lun = add_scsi_lun(
            &dev,
            "host0",
            "target0:0:0",
            "0:0:0:0",
            "GuliKit",
            "Updater",
            "1.00",
        );
        fs::create_dir_all(lun.join("block/sdc")).unwrap();

        let mounts_path = write_mounts(
            tmp.path(),
            "/dev/sdc /media/user/GuliKit vfat ro,relatime 0 0\n",
        );
        let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
        assert_eq!(snapshot.candidates.len(), 1);
        assert_eq!(snapshot.candidates[0].disks.len(), 1);
        assert!(!snapshot.candidates[0].disks[0].writable);
    }

    #[test]
    fn unrelated_usb_devices_are_ignored_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "usb1",
                vid: "1d6b",
                pid: "0002",
                busnum: "1",
                devnum: "1",
                devpath: "0",
                manufacturer: Some("Linux"),
                product: Some("xHCI Host Controller"),
                config_value: Some("1"),
            },
        );
        create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-3",
                vid: "046d",
                pid: "c52b",
                busnum: "1",
                devnum: "4",
                devpath: "3",
                manufacturer: Some("Logitech"),
                product: Some("USB Receiver"),
                config_value: Some("1"),
            },
        );

        let mounts_path = write_mounts(tmp.path(), "/dev/nvme0n1p2 / ext4 rw 0 0\n");
        let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
        assert_eq!(snapshot.candidates, Vec::<NativeCandidate>::new());
        assert_eq!(snapshot.incomplete, Vec::<String>::new());
        assert_eq!(snapshot.auto_detect(), AutoDetectSnapshot::None);
    }

    #[test]
    fn ancestor_is_stable_across_reenumeration_while_generation_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-2",
                vid: "34d3",
                pid: "1100",
                busnum: "1",
                devnum: "5",
                devpath: "2",
                manufacturer: None,
                product: None,
                config_value: Some("1"),
            },
        );
        let mounts_path = write_mounts(tmp.path(), "");
        let first = discover_at(&usb_root, &mounts_path).unwrap();

        write_attr(&usb_root.join("1-2"), "devnum", "6");
        let second = discover_at(&usb_root, &mounts_path).unwrap();

        assert_eq!(first.candidates[0].ancestor, second.candidates[0].ancestor);
        assert_ne!(
            first.candidates[0].generation,
            second.candidates[0].generation
        );
    }

    #[test]
    fn conflicting_model_and_incomplete_devices_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-1",
                vid: "34d3",
                pid: "1100",
                busnum: "1",
                devnum: "2",
                devpath: "1",
                manufacturer: Some("GuliKit"),
                product: Some("NS38 Controller"),
                config_value: Some("1"),
            },
        );
        let mounts_path = write_mounts(tmp.path(), "");
        let conflicting = discover_at(&usb_root, &mounts_path).unwrap();
        assert!(conflicting.candidates[0].conflicting_model);
        assert_eq!(conflicting.auto_detect(), AutoDetectSnapshot::Ambiguous);
        assert!(conflicting.select(true, Component::Main).is_err());

        // Clear conflict, then test unconfigured bConfigurationValue.
        write_attr(&usb_root.join("1-1"), "product", "NS39 Controller");
        write_attr(&usb_root.join("1-1"), "bConfigurationValue", "0");
        let incomplete = discover_at(&usb_root, &mounts_path).unwrap();
        assert_ne!(incomplete.incomplete, Vec::<String>::new());
        assert_eq!(incomplete.auto_detect(), AutoDetectSnapshot::Ambiguous);
        assert!(incomplete.select(true, Component::Main).is_err());
    }

    #[test]
    fn permission_guidance_includes_least_privilege_udev_rules_for_both_modes() {
        for component in [Component::Main, Component::Bluetooth] {
            let text = permission_guidance(component);
            assert!(text.contains("34d3"), "{text}");
            assert!(text.contains("1100"), "{text}");
            assert!(text.contains("8087"), "{text}");
            assert!(text.contains("1024"), "{text}");
            assert!(text.contains("TAG+=\"uaccess\""), "{text}");
        }
    }

    #[test]
    fn usb_observations_feed_shared_identity_catalog_and_ignore_unrelated_devices() {
        use crate::discovery::identify_gulikit_devices;
        use gulikit_core::identity::{DeviceIdentification, FlashSupport, IdentificationReport};

        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "usb1",
                vid: "1d6b",
                pid: "0002",
                busnum: "1",
                devnum: "1",
                devpath: "0",
                manufacturer: Some("Linux"),
                product: Some("xHCI Host Controller"),
                config_value: Some("1"),
            },
        );
        create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-2",
                vid: "046d",
                pid: "c52b",
                busnum: "1",
                devnum: "2",
                devpath: "2",
                manufacturer: Some("Logitech"),
                product: Some("USB Receiver"),
                config_value: Some("1"),
            },
        );
        let mounts_path = write_mounts(tmp.path(), "/dev/nvme0n1p2 / ext4 rw 0 0\n");

        let none_obs = discover_usb_observations_at(&usb_root, &mounts_path).unwrap();
        assert_eq!(none_obs.len(), 2);
        assert_eq!(
            identify_gulikit_devices(&none_obs),
            IdentificationReport::NoDevice
        );

        let dock = create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-5",
                vid: "1f29",
                pid: "87e1",
                busnum: "1",
                devnum: "8",
                devpath: "5",
                manufacturer: Some("GuliKit"),
                product: Some("GuliKit Switch 2 Dock NS35"),
                config_value: Some("1"),
            },
        );
        write_attr(&dock, "bcdDevice", "0102");

        let with_dock = discover_usb_observations_at(&usb_root, &mounts_path).unwrap();
        let dock_obs = with_dock
            .iter()
            .find(|obs| obs.usb == UsbId::new(0x1f29, 0x87e1))
            .unwrap();
        assert_eq!(dock_obs.bcd_device, Some(0x0102));
        match identify_gulikit_devices(&with_dock) {
            IdentificationReport::Single(DeviceIdentification::Exact {
                product_id,
                flash_support,
                ..
            }) => {
                assert_eq!(product_id, "ns35");
                assert_eq!(flash_support, FlashSupport::Unsupported);
            }
            other => panic!("expected Single Exact ns35, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_standard_update_volume_labels_match_and_unrelated_flash_drives_are_rejected() {
        for (dir_name, vid, pid, mount_name, expected_label) in [
            ("1-2", "1234", "5678", "GuliKit\\040BT", "GuliKit BT"),
            ("1-3", "1234", "5679", "GuliKitPC05", "GuliKitPC05"),
            ("1-4", "1234", "567a", "GuliKit\\040DG3", "GuliKit DG3"),
            ("1-5", "1234", "567b", "GuliKit", "GuliKit"),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let usb_root = tmp.path().join("usb");
            let dev = create_usb_device(
                &usb_root,
                &UsbFixture {
                    dir_name,
                    vid,
                    pid,
                    busnum: "1",
                    devnum: "9",
                    devpath: "2",
                    manufacturer: None,
                    product: None,
                    config_value: Some("1"),
                },
            );
            let iface = add_bot_interface(&dev, &format!("{dir_name}:1.0"));
            let lun = add_scsi_lun(
                &iface,
                "host0",
                "target0:0:0",
                "0:0:0:0",
                "Generic",
                "Flash Disk",
                "1.00",
            );
            let sda1 = lun.join("block/sda/sda1");
            write_attr(&sda1, "partition", "1");
            write_attr(&sda1, "ro", "0");

            let mounts_path = write_mounts(
                tmp.path(),
                &format!("/dev/sda1 /run/media/mjc/{mount_name} vfat rw 0 0\n"),
            );
            let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
            assert!(snapshot.incomplete.is_empty(), "{:?}", snapshot.incomplete);
            assert_eq!(
                snapshot.candidates.len(),
                1,
                "expected {expected_label} to match"
            );
            let candidate = &snapshot.candidates[0];
            assert!(candidate.main_volume_candidate);
            assert!(!candidate.bluetooth_transport_candidate);
            let mounted = candidate
                .disks
                .iter()
                .find(|disk| !disk.mount.as_os_str().is_empty())
                .expect("expected a mounted disk entry");
            assert_eq!(mounted.volume_label.as_deref(), Some(expected_label));
        }

        // Unrelated USB flash drives must be ignored completely.
        for unrelated_label in ["BACKUP", "NO\\040NAME", "GuliKitBackup"] {
            let tmp = tempfile::tempdir().unwrap();
            let usb_root = tmp.path().join("usb");
            let dev = create_usb_device(
                &usb_root,
                &UsbFixture {
                    dir_name: "1-6",
                    vid: "0951",
                    pid: "1666",
                    busnum: "1",
                    devnum: "10",
                    devpath: "6",
                    manufacturer: Some("Kingston"),
                    product: Some("DataTraveler"),
                    config_value: Some("1"),
                },
            );
            let iface = add_bot_interface(&dev, "1-6:1.0");
            let lun = add_scsi_lun(
                &iface,
                "host0",
                "target0:0:0",
                "0:0:0:0",
                "Kingston",
                "DataTraveler",
                "1.00",
            );
            write_attr(&lun.join("block/sdb/sdb1"), "partition", "1");
            let mounts_path = write_mounts(
                tmp.path(),
                &format!("/dev/sdb1 /run/media/mjc/{unrelated_label} vfat rw 0 0\n"),
            );
            let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
            assert!(
                snapshot.candidates.is_empty(),
                "unrelated volume {unrelated_label} should be rejected"
            );
            assert_eq!(snapshot.incomplete, Vec::<String>::new());
        }
    }

    #[cfg(unix)]
    #[test]
    fn guli_disk_storage_identity_matches_even_with_non_standard_usb_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        let dev = create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-7",
                vid: "1234",
                pid: "abcd",
                busnum: "1",
                devnum: "11",
                devpath: "7",
                manufacturer: None,
                product: None,
                config_value: Some("1"),
            },
        );
        let iface = add_bot_interface(&dev, "1-7:1.0");
        let lun = add_scsi_lun(
            &iface,
            "host0",
            "target0:0:0",
            "0:0:0:0",
            "GULI",
            "Disk",
            "1.00",
        );
        write_attr(&lun.join("block/sdc/sdc1"), "partition", "1");
        write_attr(&lun.join("block/sdc/sdc1"), "ro", "0");
        let mounts_path = write_mounts(
            tmp.path(),
            "/dev/sdc1 /run/media/mjc/GuliKit\\040BT vfat rw 0 0\n",
        );
        let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
        assert_eq!(snapshot.incomplete, Vec::<String>::new());
        assert_eq!(snapshot.candidates.len(), 1);
        assert!(snapshot.candidates[0].observed_profile);
        assert!(snapshot.candidates[0].main_volume_candidate);
        let mounted = snapshot.candidates[0]
            .disks
            .iter()
            .find(|disk| !disk.mount.as_os_str().is_empty())
            .expect("expected a mounted disk entry");
        assert_eq!(mounted.volume_label.as_deref(), Some("GuliKit BT"));
    }

    #[cfg(unix)]
    #[test]
    fn probe_main_at_reads_guli_txt_from_correlated_mount() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        let mount_dir = tmp.path().join("GuliKit");
        fs::create_dir_all(&mount_dir).unwrap();
        fs::write(
            mount_dir.join("GULI.TXT"),
            b"www.gulikit.com \r\nversion 5.9",
        )
        .unwrap();

        let dev = create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-2",
                vid: "34d3",
                pid: "1100",
                busnum: "1",
                devnum: "7",
                devpath: "2",
                manufacturer: Some("GuliKit"),
                product: Some("NS39 Controller"),
                config_value: Some("1"),
            },
        );
        let iface = add_bot_interface(&dev, "1-2:1.0");
        let lun = add_scsi_lun(
            &iface,
            "host0",
            "target0:0:0",
            "0:0:0:0",
            "GuliKit",
            "Updater",
            "1.00",
        );
        let sda1 = lun.join("block/sda/sda1");
        write_attr(&sda1, "partition", "1");
        write_attr(&sda1, "ro", "0");

        let mount_line = format!(
            "/dev/sda1 {} vfat rw,nosuid,nodev 0 0\n",
            mount_dir.display()
        );
        let mounts_path = write_mounts(tmp.path(), &mount_line);

        let (target, raw) = probe_main_at(&usb_root, &mounts_path, true).unwrap();
        assert_eq!(target.mount.as_deref(), Some(mount_dir.as_path()));
        let parsed = gulikit_core::version::MainVersion::parse(&raw).unwrap();
        assert_eq!(parsed.to_string(), "5.9");
    }

    #[test]
    fn discover_ns35_at_finds_normal_and_bootloader_nodes_and_rejects_bad_bus_dev() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-2",
                vid: "343c",
                pid: "0000",
                busnum: "1",
                devnum: "7",
                devpath: "2",
                manufacturer: None,
                product: Some("USB Type-C Digital AV Adapter"),
                config_value: Some("1"),
            },
        );
        create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "2-3",
                vid: "1f29",
                pid: "0000",
                busnum: "2",
                devnum: "14",
                devpath: "3",
                manufacturer: None,
                product: None,
                config_value: Some("1"),
            },
        );
        create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "2-4",
                vid: "34d3",
                pid: "1100",
                busnum: "2",
                devnum: "15",
                devpath: "4",
                manufacturer: Some("GuliKit"),
                product: Some("NS39"),
                config_value: Some("1"),
            },
        );

        let found = discover_ns35_at(&usb_root).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].vendor, 0x343c);
        assert_eq!(found[0].product, 0x0000);
        assert_eq!(found[0].bus_num, 1);
        assert_eq!(found[0].dev_num, 7);
        assert_eq!(found[0].dev_path, PathBuf::from("/dev/bus/usb/001/007"));
        assert_eq!(
            found[0].product_string.as_deref(),
            Some("USB Type-C Digital AV Adapter")
        );
        assert_eq!(found[1].vendor, 0x1f29);
        assert_eq!(found[1].dev_path, PathBuf::from("/dev/bus/usb/002/014"));
        assert_eq!(found[1].product_string, None);

        let native = found[0].to_native_candidate();
        assert_eq!(native.ancestor, found[0].entry_id);
        assert_eq!(native.generation, found[0].entry_id);
        assert!(!native.main_volume_candidate);
        assert!(!native.bluetooth_transport_candidate);
        assert_eq!(
            native.usb,
            Some(UsbIdentity {
                vendor: 0x343c,
                product: 0x0000
            })
        );
        assert_eq!(native.disks, [] as [Disk; 0]);
        assert!(native.mount.is_none());

        // Stable entry_id across repeated scans.
        assert_eq!(
            discover_ns35_at(&usb_root).unwrap()[0].entry_id,
            found[0].entry_id
        );

        // Zero busnum must fail loudly for a matching NS35 VID:PID.
        write_attr(&usb_root.join("1-2"), "busnum", "0");
        assert!(discover_ns35_at(&usb_root).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn find_scsi_generic_node_at_correlates_lun0_and_rejects_nonzero_or_multiple() {
        let tmp = tempfile::tempdir().unwrap();
        let usb_root = tmp.path().join("usb");
        let dev = create_usb_device(
            &usb_root,
            &UsbFixture {
                dir_name: "1-4",
                vid: "8087",
                pid: "1024",
                busnum: "1",
                devnum: "12",
                devpath: "4",
                manufacturer: Some("Actions"),
                product: Some("Gamepad Updater"),
                config_value: Some("1"),
            },
        );
        let iface = add_bot_interface(&dev, "1-4:1.0");
        let lun = add_scsi_lun(
            &iface,
            "host1",
            "target1:0:0",
            "1:0:0:0",
            "Gamepad",
            "Updater",
            "1.00",
        );
        let mounts_path = write_mounts(tmp.path(), "");
        let snapshot = discover_at(&usb_root, &mounts_path).unwrap();
        let ancestor = snapshot.candidates[0].ancestor;

        // No scsi_generic directory yet -> Ok(None).
        assert_eq!(
            find_scsi_generic_node_at(&usb_root, ancestor).unwrap(),
            None
        );

        // Add LUN 0 sg3 -> Ok(Some("/dev/sg3")).
        fs::create_dir_all(lun.join("scsi_generic/sg3")).unwrap();
        assert_eq!(
            find_scsi_generic_node_at(&usb_root, ancestor).unwrap(),
            Some(PathBuf::from("/dev/sg3"))
        );

        // Unmatched ancestor -> Ok(None).
        assert_eq!(
            find_scsi_generic_node_at(&usb_root, ancestor.wrapping_add(1)).unwrap(),
            None
        );

        // Adding a second sg node must be refused rather than guessing.
        fs::create_dir_all(lun.join("scsi_generic/sg4")).unwrap();
        assert!(find_scsi_generic_node_at(&usb_root, ancestor).is_err());

        // Non-zero LUN must be refused.
        let lun1_tmp = tempfile::tempdir().unwrap();
        let lun1_root = lun1_tmp.path().join("usb");
        let dev1 = create_usb_device(
            &lun1_root,
            &UsbFixture {
                dir_name: "1-5",
                vid: "8087",
                pid: "1024",
                busnum: "1",
                devnum: "13",
                devpath: "5",
                manufacturer: None,
                product: None,
                config_value: Some("1"),
            },
        );
        let lun1 = add_scsi_lun(
            &add_bot_interface(&dev1, "1-5:1.0"),
            "host2",
            "target2:0:0",
            "2:0:0:1",
            "Gamepad",
            "Updater",
            "1.00",
        );
        fs::create_dir_all(lun1.join("scsi_generic/sg9")).unwrap();
        let lun1_ancestor = session_ancestor_id(1, "5");
        assert!(find_scsi_generic_node_at(&lun1_root, lun1_ancestor).is_err());
    }

    #[test]
    fn sg_io_layout_builder_and_sense_evaluation() {
        // Verify exact Linux ABI sizes.
        if cfg!(target_pointer_width = "64") {
            assert_eq!(std::mem::size_of::<SgIoRequest>(), 88);
            assert_eq!(std::mem::offset_of!(SgIoRequest, dxferp), 16);
            assert_eq!(std::mem::offset_of!(SgIoRequest, usr_ptr), 56);
            assert_eq!(std::mem::offset_of!(SgIoRequest, status), 64);
            assert_eq!(std::mem::offset_of!(SgIoRequest, resid), 72);
        } else if cfg!(target_pointer_width = "32") {
            assert_eq!(std::mem::size_of::<SgIoRequest>(), 64);
        }

        let mut cdb = [0xf1_u8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut data = [0_u8; 20];
        let mut sense = [0_u8; SG_SENSE_BUFFER_LEN];
        let mut hdr = SgIoRequest::build(
            SG_DXFER_FROM_DEV,
            cdb.as_mut_ptr(),
            cdb.len(),
            data.as_mut_ptr().cast(),
            data.len(),
            sense.as_mut_ptr(),
            sense.len(),
            SG_DEFAULT_TIMEOUT_MS,
        )
        .unwrap();
        assert_eq!(hdr.interface_id, i32::from(b'S'));
        assert_eq!(hdr.timeout, 5_000);
        assert_eq!(hdr.mx_sb_len, 32);
        assert_eq!(evaluate_sg_io_result(&hdr, 20, &sense).unwrap(), 20);
        hdr.resid = 19;
        assert_eq!(evaluate_sg_io_result(&hdr, 20, &sense).unwrap(), 1);
        hdr.resid = -1;
        assert!(evaluate_sg_io_result(&hdr, 20, &sense).is_err());
        hdr.resid = 21;
        assert!(evaluate_sg_io_result(&hdr, 20, &sense).is_err());

        // Fixed-format SCSI CHECK CONDITION sense decoding.
        sense[0] = 0x70;
        sense[2] = 0x05; // ILLEGAL REQUEST
        sense[7] = 10;
        sense[12] = 0x20; // INVALID COMMAND OPERATION CODE
        sense[13] = 0x00;
        hdr.resid = 0;
        hdr.status = SG_SCSI_STATUS_CHECK_CONDITION;
        hdr.driver_status = SG_DRIVER_SENSE;
        hdr.sb_len_wr = 18;
        let err = evaluate_sg_io_result(&hdr, 20, &sense).unwrap_err();
        assert!(err.contains("key=0x5"), "{err}");
        assert!(err.contains("asc=0x20"), "{err}");
        assert!(err.contains("ascq=0x00"), "{err}");

        assert!(
            SgIoRequest::build(
                0,
                cdb.as_ptr(),
                cdb.len(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
                5_000,
            )
            .is_err()
        );
        assert!(
            SgIoRequest::build(
                SG_DXFER_TO_DEV,
                cdb.as_ptr(),
                17,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
                5_000,
            )
            .is_err()
        );
    }

    #[test]
    fn usbdevfs_control_layout_and_errno_classification() {
        if cfg!(target_pointer_width = "64") {
            assert_eq!(std::mem::size_of::<UsbDevFsCtrlTransfer>(), 24);
            assert_eq!(std::mem::offset_of!(UsbDevFsCtrlTransfer, timeout), 8);
            assert_eq!(std::mem::offset_of!(UsbDevFsCtrlTransfer, data), 16);
            assert_eq!(usbdevfs_control_ioctl(24), 0xc018_5500);
        } else if cfg!(target_pointer_width = "32") {
            assert_eq!(std::mem::size_of::<UsbDevFsCtrlTransfer>(), 16);
            assert_eq!(usbdevfs_control_ioctl(16), 0xc010_5500);
        }

        let mut data = [0_u8; 8];
        let ctrl = UsbDevFsCtrlTransfer::build(
            0xc0,
            0x12,
            0x0001,
            0x00c0,
            data.as_mut_ptr().cast(),
            data.len(),
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(ctrl.length, 8);
        assert_eq!(ctrl.timeout, 1);
        assert!(
            UsbDevFsCtrlTransfer::build(
                0x40,
                0x11,
                0,
                0,
                std::ptr::null_mut(),
                usize::from(u16::MAX) + 1,
                Duration::from_secs(5),
            )
            .is_err()
        );

        assert_eq!(
            classify_linux_usb_errno(linux_errno::ETIMEDOUT),
            Ns35IoErrorKind::Timeout
        );
        for disconnected in [
            linux_errno::ENODEV,
            linux_errno::ESHUTDOWN,
            linux_errno::ECONNRESET,
            linux_errno::ENOENT,
        ] {
            assert_eq!(
                classify_linux_usb_errno(disconnected),
                Ns35IoErrorKind::Disconnected
            );
        }
        assert_eq!(
            classify_linux_usb_errno(linux_errno::EPIPE),
            Ns35IoErrorKind::Stall
        );
        for perm in [linux_errno::EACCES, linux_errno::EPERM] {
            assert_eq!(classify_linux_usb_errno(perm), Ns35IoErrorKind::Other);
            let msg = format_linux_usb_errno(perm, "open /dev/bus/usb/001/002");
            assert!(
                msg.contains("contrib/linux/70-gulikit-updater.rules"),
                "{msg}"
            );
        }
        assert!(scsi_generic_missing_guidance().contains("modprobe sg"));
        assert!(validate_linux_block_name("sda1").is_ok());
        assert!(validate_linux_block_name("mmcblk0p1").is_ok());
        for bad in ["", ".sda", "../sda", "sda/1", "sda 1"] {
            assert!(validate_linux_block_name(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn observe_completion_distinguishes_pending_detach_and_reenumeration() {
        use gulikit_core::update::CompletionDecision;
        let target = NativeCandidate {
            ancestor: 10,
            generation: 20,
            main_volume_candidate: true,
            bluetooth_transport_candidate: false,
            observed_profile: true,
            conflicting_model: false,
            usb: Some(UsbIdentity::for_update_mode(Component::Main)),
            storage_identities: Vec::new(),
            disks: Vec::new(),
            mount: Some(PathBuf::from("/media/user/GuliKit")),
        };
        let same = Snapshot {
            candidates: vec![target.clone()],
            incomplete: Vec::new(),
        };
        assert_eq!(
            observe_completion(&target, &same).decision(),
            CompletionDecision::Pending
        );
        assert_eq!(observe_completion(&target, &same).at_deadline(), Ok(false));

        let detached = Snapshot {
            candidates: Vec::new(),
            incomplete: Vec::new(),
        };
        assert_eq!(
            observe_completion(&target, &detached).decision(),
            CompletionDecision::ExpectedDetach
        );

        let mut reenumerated = target.clone();
        reenumerated.generation = 21;
        let reenum_snap = Snapshot {
            candidates: vec![reenumerated],
            incomplete: Vec::new(),
        };
        assert_eq!(
            observe_completion(&target, &reenum_snap).decision(),
            CompletionDecision::Invalidated
        );

        let mut other = target.clone();
        other.ancestor = 99;
        let other_snap = Snapshot {
            candidates: vec![other],
            incomplete: Vec::new(),
        };
        assert_eq!(
            observe_completion(&target, &other_snap).decision(),
            CompletionDecision::Invalidated
        );
    }
}
