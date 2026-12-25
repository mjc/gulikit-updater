//! Linux sysfs USB discovery and `/proc/mounts` mount-correlation adapter.
//!
//! This read-only adapter builds the same [`Snapshot`] consumed by macOS so
//! passive detection and candidate selection follow identical core rules.

use crate::discovery::{
    Disk, NativeCandidate, Snapshot, StorageIdentity, UsbIdentity, fnv1a_64, has_conflicting_model,
    is_bluetooth_storage_profile, is_guli_disk_storage_profile, is_gulikit_update_volume_label,
};
use gulikit_core::{identity::UsbDeviceObservation, package::Component, profile::UsbId};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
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
For least-privilege local session access via udev (for example /etc/udev/rules.d/70-gulikit-updater.rules):\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"34d3\", ATTR{idProduct}==\"1100\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"8087\", ATTR{idProduct}==\"1024\", TAG+=\"uaccess\"\n\
Then reload rules with `sudo udevadm control --reload-rules && sudo udevadm trigger` and reconnect the controller."
        }
        Component::Bluetooth => {
            "Bluetooth update mode (8087:1024) requires user read/write access to the USB device node \
without running the updater as root or using world-writable permissions. \
Add least-privilege udev rules using uaccess (for example /etc/udev/rules.d/70-gulikit-updater.rules):\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"34d3\", ATTR{idProduct}==\"1100\", TAG+=\"uaccess\"\n\
SUBSYSTEM==\"usb\", ATTR{idVendor}==\"8087\", ATTR{idProduct}==\"1024\", TAG+=\"uaccess\"\n\
Then reload rules with `sudo udevadm control --reload-rules && sudo udevadm trigger` and reconnect the controller."
        }
    }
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
}
