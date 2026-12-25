//! Portable discovery records produced by native host adapters.
use gulikit_core::{
    device::{Candidate, Discovery},
    identity::{
        DeviceCatalog, DeviceIdentification, IdentificationReport, UsbDeviceObservation,
        identify_connected,
    },
    package::Component,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Filter a host-wide list of USB observations to `GuliKit` candidates (dropping
/// unrelated USB hubs, keyboards, mice, etc.) and classify them through the
/// shared [`DeviceCatalog`].
#[must_use]
pub fn identify_gulikit_devices(observations: &[UsbDeviceObservation]) -> IdentificationReport {
    let catalog = DeviceCatalog::shared();
    let relevant: Vec<UsbDeviceObservation> = observations
        .iter()
        .filter(|obs| {
            !matches!(
                catalog.identify_observation(obs),
                DeviceIdentification::Unknown { .. }
            )
        })
        .cloned()
        .collect();
    identify_connected(&relevant)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub struct Disk {
    pub bsd: String,
    pub mount: PathBuf,
    pub writable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_label: Option<String>,
}

/// Return `true` when `label` matches a documented `GuliKit` mass-storage
/// update volume label (case-insensitive).
///
/// Recognizes `GuliKit`, `GuliKit BT`, `GuliKitPC05`, `GuliKit DG3`, and
/// `GuliKit *` (prefix `GuliKit `). Unrelated labels such as `BACKUP`,
/// `NO NAME`, or `GuliKitBackup` return `false`.
#[must_use]
pub fn is_gulikit_update_volume_label(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "gulikit" | "gulikit bt" | "gulikitpc05" | "gulikit dg3"
    ) || lower.starts_with("gulikit ")
}

/// Classification of a `GULI.TXT` readback failure on a mass-storage update volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuliTxtErrorKind {
    /// The mounted volume root is intact, but `GULI.TXT` does not exist.
    MissingGuliTxt,
    /// `GULI.TXT` is present or could not be safely read/validated, or the volume changed.
    CorruptGuliTxt,
}

/// Structured error distinguishing an absent `GULI.TXT` from a corrupt or unsafe one.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GuliTxtReadError {
    /// The mounted update volume is intact, but does not contain `GULI.TXT`.
    #[error("GULI.TXT is not present on the update volume")]
    MissingGuliTxt,
    /// `GULI.TXT` could not be safely read or failed validation, or the volume/session changed.
    #[error("GULI.TXT read failed: {0}")]
    CorruptGuliTxt(String),
}

/// Classify a `GULI.TXT` read error string from [`crate::volume::Volume::read_version`].
///
/// Only a clean `ENOENT` / "No such file or directory" failure while
/// `volume_root_intact` is `true` is classified as [`GuliTxtErrorKind::MissingGuliTxt`];
/// symlinks, oversized files, directories, vanished mounts, and permission errors
/// remain [`GuliTxtErrorKind::CorruptGuliTxt`].
#[must_use]
pub fn classify_guli_txt_error(error: &str, volume_root_intact: bool) -> GuliTxtErrorKind {
    if volume_root_intact
        && (error.contains("ENOENT")
            || error
                .to_ascii_lowercase()
                .contains("no such file or directory"))
    {
        GuliTxtErrorKind::MissingGuliTxt
    } else {
        GuliTxtErrorKind::CorruptGuliTxt
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
pub struct StorageIdentity {
    pub entry: u64,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub revision: Option<String>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct UsbIdentity {
    pub vendor: u16,
    pub product: u16,
}
impl UsbIdentity {
    #[must_use]
    pub const fn for_update_mode(component: Component) -> Self {
        let (vendor, product) = match component {
            Component::Main => (0x34d3, 0x1100),
            Component::Bluetooth => (0x8087, 0x1024),
        };
        Self { vendor, product }
    }
    #[must_use]
    pub fn matches_update_mode(self, component: Component) -> bool {
        self == Self::for_update_mode(component)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Native snapshot fields are independent observations, not mutually exclusive states"
)]
pub struct NativeCandidate {
    pub ancestor: u64,
    pub generation: u64,
    /// A mounted volume to inspect, not proof of valid GULI.TXT or writable media.
    pub main_volume_candidate: bool,
    /// A correlated command path; successful F1 is separate protocol evidence.
    pub bluetooth_transport_candidate: bool,
    pub observed_profile: bool,
    pub conflicting_model: bool,
    #[serde(default)]
    pub usb: Option<UsbIdentity>,
    pub storage_identities: Vec<StorageIdentity>,
    pub disks: Vec<Disk>,
    pub mount: Option<PathBuf>,
}
impl NativeCandidate {
    #[must_use]
    pub fn has_known_usb_ids(&self, component: Component) -> bool {
        !self.conflicting_model
            && self
                .usb
                .is_some_and(|usb| usb.matches_update_mode(component))
    }
    pub(crate) fn core(&self) -> Candidate {
        Candidate {
            ancestor: self.ancestor,
            generation: self.generation,
            main_access: self.main_volume_candidate,
            bluetooth_access: self.bluetooth_transport_candidate,
            observed_profile: self.observed_profile,
            conflicting_model: self.conflicting_model,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectedAttachment {
    pub component: Component,
    pub ancestor: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoDetectSnapshot {
    None,
    Ready(DetectedAttachment),
    MountingMain,
    Ambiguous,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Snapshot {
    pub candidates: Vec<NativeCandidate>,
    pub incomplete: Vec<String>,
}
impl Snapshot {
    /// Classify a read-only discovery snapshot for passive UI auto-detection.
    ///
    /// Only a single, unambiguous candidate with known update-mode USB IDs is
    /// eligible for automatic inspection; incomplete or multi-device snapshots
    /// stay manual.
    #[must_use]
    pub fn auto_detect(&self) -> AutoDetectSnapshot {
        if !self.incomplete.is_empty() {
            return AutoDetectSnapshot::Ambiguous;
        }
        match self.candidates.as_slice() {
            [] => AutoDetectSnapshot::None,
            [candidate] => {
                if candidate.has_known_usb_ids(Component::Main) {
                    if candidate.main_volume_candidate && candidate.mount.is_some() {
                        AutoDetectSnapshot::Ready(DetectedAttachment {
                            component: Component::Main,
                            ancestor: candidate.ancestor,
                            generation: candidate.generation,
                        })
                    } else {
                        AutoDetectSnapshot::MountingMain
                    }
                } else if candidate.has_known_usb_ids(Component::Bluetooth)
                    && candidate.bluetooth_transport_candidate
                {
                    AutoDetectSnapshot::Ready(DetectedAttachment {
                        component: Component::Bluetooth,
                        ancestor: candidate.ancestor,
                        generation: candidate.generation,
                    })
                } else {
                    AutoDetectSnapshot::Ambiguous
                }
            }
            _ => AutoDetectSnapshot::Ambiguous,
        }
    }
    ///
    /// # Errors
    ///
    /// Returns an error for incomplete or ambiguous discovery, unknown USB IDs
    /// without an explicit model choice, conflicting identity, or absent component access.
    pub fn select(&self, confirmed: bool, component: Component) -> Result<NativeCandidate, String> {
        let recognized = !self.candidates.is_empty()
            && self
                .candidates
                .iter()
                .all(|candidate| candidate.has_known_usb_ids(component));
        let selected = Discovery::select_from(
            self.candidates.iter().map(NativeCandidate::core),
            !self.incomplete.is_empty(),
            confirmed || recognized,
            component,
        )
        .map_err(|e| e.to_string())?;
        self.candidates
            .iter()
            .find(|c| c.ancestor == selected.ancestor)
            .cloned()
            .map(|mut candidate| {
                // Native iterator order is not attachment identity. Preserve all
                // entries and fields while making exact session checks stable.
                candidate.disks.sort();
                candidate.storage_identities.sort();
                candidate
            })
            .ok_or_else(|| "Selected attachment vanished".into())
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn validate_transport(
        &self,
        target: &NativeCandidate,
        component: Component,
    ) -> Result<(), String> {
        let selected = Discovery::select_from(
            self.candidates.iter().map(NativeCandidate::core),
            !self.incomplete.is_empty(),
            true,
            component,
        )
        .map_err(|e| e.to_string())?;
        if selected.ancestor != target.ancestor || selected.generation != target.generation {
            return Err("Transport attachment changed".into());
        }
        Ok(())
    }
}

const CONFLICTING_MODEL_TOKENS: &[&str] = &[
    "ns38",
    "ns59",
    "ns08",
    "ns09",
    "ns28",
    "ns29",
    "ns37",
    "kk2",
    "kk3 pro",
    "kingkong 2",
    "kingkong2",
];

pub(crate) fn is_bluetooth_storage_profile(identity: &StorageIdentity) -> bool {
    identity.vendor.as_deref() == Some("Gamepad")
        && identity.product.as_deref() == Some("Updater")
        && identity.revision.as_deref() == Some("1.00")
}

pub(crate) fn is_guli_disk_storage_profile(identity: &StorageIdentity) -> bool {
    identity
        .vendor
        .as_deref()
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("guli"))
        && identity
            .product
            .as_deref()
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("disk"))
}

pub(crate) fn has_conflicting_model(
    manufacturer: Option<&str>,
    product: Option<&str>,
    storage_identities: &[StorageIdentity],
) -> bool {
    let mut fields = Vec::new();
    if let Some(value) = manufacturer {
        fields.push(value);
    }
    if let Some(value) = product {
        fields.push(value);
    }
    for identity in storage_identities {
        if let Some(value) = identity.vendor.as_deref() {
            fields.push(value);
        }
        if let Some(value) = identity.product.as_deref() {
            fields.push(value);
        }
    }
    fields.into_iter().any(contains_conflicting_model_token)
}

fn contains_conflicting_model_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    CONFLICTING_MODEL_TOKENS
        .iter()
        .any(|token| contains_word_token(&lower, token))
}

fn contains_word_token(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        let left_ok = abs == 0
            || !haystack[..abs]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric);
        let right_ok = end == haystack.len()
            || !haystack[end..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

pub(crate) fn fnv1a_64(parts: &[&[u8]]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for part in parts {
        let len = (part.len() as u64).to_le_bytes();
        for byte in len {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
        for &byte in *part {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(PRIME);
        }
    }
    if hash == 0 { 1 } else { hash }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognized_usb_ids_select_without_a_manual_confirmation() {
        for (component, vendor, product) in [
            (Component::Main, 0x34d3, 0x1100),
            (Component::Bluetooth, 0x8087, 0x1024),
        ] {
            let snapshot: Snapshot = serde_json::from_value(serde_json::json!({
                "candidates":[{
                    "ancestor":1,"generation":1,"main_volume_candidate":true,
                    "bluetooth_transport_candidate":true,"observed_profile":true,
                    "conflicting_model":false,"storage_identities":[],"disks":[],"mount":null,
                    "usb":{"vendor":vendor,"product":product}
                }], "incomplete":[]
            }))
            .unwrap();
            assert_eq!(snapshot.select(false, component).unwrap().ancestor, 1);
        }
    }

    #[test]
    fn automatic_identification_refuses_missing_unknown_and_wrong_mode_ids() {
        let mut snapshot: Snapshot = serde_json::from_value(serde_json::json!({
            "candidates":[{
                "ancestor":1,"generation":1,"main_volume_candidate":true,
                "bluetooth_transport_candidate":true,"observed_profile":true,
                "conflicting_model":false,"storage_identities":[
                    {"entry":2,"vendor":"Gamepad","product":"Updater","revision":"1.00"}
                ],"disks":[],"mount":null
            }], "incomplete":[]
        }))
        .unwrap();
        for (component, wrong_mode) in [
            (
                Component::Main,
                UsbIdentity {
                    vendor: 0x8087,
                    product: 0x1024,
                },
            ),
            (
                Component::Bluetooth,
                UsbIdentity {
                    vendor: 0x34d3,
                    product: 0x1100,
                },
            ),
        ] {
            for usb in [
                None,
                Some(wrong_mode),
                Some(UsbIdentity {
                    vendor: 0x1234,
                    product: 0x5678,
                }),
            ] {
                snapshot.candidates[0].usb = usb;
                assert!(snapshot.select(false, component).is_err());
            }
        }
        snapshot.candidates[0].usb = Some(UsbIdentity {
            vendor: 0x34d3,
            product: 0x1100,
        });
        snapshot.candidates[0].conflicting_model = true;
        assert!(snapshot.select(false, Component::Main).is_err());
        snapshot.candidates[0].conflicting_model = false;
        snapshot
            .incomplete
            .push("USB properties unavailable".into());
        assert!(snapshot.select(false, Component::Main).is_err());
        snapshot.incomplete.clear();
        let mut other = snapshot.candidates[0].clone();
        other.ancestor = 2;
        snapshot.candidates.push(other);
        assert!(snapshot.select(false, Component::Main).is_err());
    }

    #[test]
    fn selection_ignores_enumeration_order_but_retains_changed_device_evidence() {
        let candidate: NativeCandidate = serde_json::from_value(serde_json::json!({
            "ancestor": 1, "generation": 1, "main_volume_candidate": true,
            "bluetooth_transport_candidate": false, "observed_profile": true,
            "conflicting_model": false, "mount": "/Volumes/GuliKit",
            "disks": [
                {"bsd":"disk2", "mount":"/Volumes/GuliKit", "writable":true},
                {"bsd":"disk1", "mount":"", "writable":false}
            ],
            "storage_identities": [
                {"entry":2, "vendor":"GuliKit", "product":"Updater", "revision":"1.00"},
                {"entry":1, "vendor":null, "product":null, "revision":null}
            ]
        }))
        .unwrap();
        let mut snapshot = Snapshot {
            candidates: vec![candidate],
            incomplete: vec![],
        };
        let original = snapshot.select(true, Component::Main).unwrap();
        snapshot.candidates[0].disks.reverse();
        snapshot.candidates[0].storage_identities.reverse();
        assert_eq!(snapshot.select(true, Component::Main).unwrap(), original);
        snapshot.candidates[0].disks[0].writable = true;
        assert_ne!(snapshot.select(true, Component::Main).unwrap(), original);
        snapshot.candidates[0].disks[0].writable = false;
        snapshot.candidates[0].storage_identities[0].entry = 3;
        assert_ne!(snapshot.select(true, Component::Main).unwrap(), original);
    }

    #[test]
    fn update_volume_label_matching_covers_documented_labels_and_rejects_unrelated() {
        for valid in [
            "GuliKit",
            "gulikit",
            "GULIKIT",
            "  GuliKit  ",
            "GuliKit BT",
            "gulikit bt",
            "GuliKitPC05",
            "gulikitpc05",
            "GULIKITPC05",
            "GuliKit DG3",
            "Gulikit Dg3",
            "gulikit dg3",
            "GuliKit NS36",
            "GuliKit Drive",
        ] {
            assert!(
                is_gulikit_update_volume_label(valid),
                "expected update volume label {valid:?} to match"
            );
        }

        for rejected in [
            "",
            "   ",
            "BACKUP",
            "NO NAME",
            "USB DISK",
            "GuliKitBackup",
            "MyGuliKit",
            "Guli",
            "PC05",
            "DG3",
        ] {
            assert!(
                !is_gulikit_update_volume_label(rejected),
                "expected unrelated volume label {rejected:?} to be rejected"
            );
        }
    }

    #[test]
    fn disk_volume_label_is_optional_for_backward_compatible_json() {
        let legacy: Disk = serde_json::from_value(
            serde_json::json!({"bsd":"disk2","mount":"/Volumes/GuliKit","writable":true}),
        )
        .unwrap();
        assert_eq!(legacy.volume_label, None);
        let legacy_json = serde_json::to_value(&legacy).unwrap();
        assert!(legacy_json.get("volume_label").is_none());

        let labeled = Disk {
            bsd: "disk3".into(),
            mount: PathBuf::from("/Volumes/GuliKitPC05"),
            writable: true,
            volume_label: Some("GuliKitPC05".into()),
        };
        let labeled_json = serde_json::to_value(&labeled).unwrap();
        assert_eq!(labeled_json["volume_label"], "GuliKitPC05");
        let roundtrip: Disk = serde_json::from_value(labeled_json).unwrap();
        assert_eq!(roundtrip, labeled);
    }

    #[test]
    fn classify_guli_txt_error_distinguishes_missing_from_corrupt_and_vanished_root() {
        assert_eq!(
            classify_guli_txt_error("ENOENT: No such file or directory", true),
            GuliTxtErrorKind::MissingGuliTxt
        );
        assert_eq!(
            classify_guli_txt_error("No such file or directory (os error 2)", true),
            GuliTxtErrorKind::MissingGuliTxt
        );
        assert_eq!(
            classify_guli_txt_error("ENOENT: No such file or directory", false),
            GuliTxtErrorKind::CorruptGuliTxt
        );
        for corrupt in [
            "GULI.TXT must be a regular file",
            "GULI.TXT exceeds 4096 bytes",
            "ELOOP: Too many levels of symbolic links",
            "Selected volume root changed; rediscovery is required",
            "EACCES: Permission denied",
        ] {
            assert_eq!(
                classify_guli_txt_error(corrupt, true),
                GuliTxtErrorKind::CorruptGuliTxt,
                "error {corrupt:?} should be CorruptGuliTxt"
            );
        }
    }

    #[test]
    fn auto_detect_classifies_ready_mounting_empty_and_ambiguous_snapshots() {
        let empty = Snapshot {
            candidates: vec![],
            incomplete: vec![],
        };
        assert_eq!(empty.auto_detect(), AutoDetectSnapshot::None);

        let mut main = NativeCandidate {
            ancestor: 10,
            generation: 10,
            main_volume_candidate: true,
            bluetooth_transport_candidate: false,
            observed_profile: true,
            conflicting_model: false,
            usb: Some(UsbIdentity::for_update_mode(Component::Main)),
            storage_identities: vec![],
            disks: vec![],
            mount: None,
        };
        assert_eq!(
            Snapshot {
                candidates: vec![main.clone()],
                incomplete: vec![],
            }
            .auto_detect(),
            AutoDetectSnapshot::MountingMain
        );

        main.mount = Some(PathBuf::from("/Volumes/GuliKit"));
        assert_eq!(
            Snapshot {
                candidates: vec![main.clone()],
                incomplete: vec![],
            }
            .auto_detect(),
            AutoDetectSnapshot::Ready(DetectedAttachment {
                component: Component::Main,
                ancestor: 10,
                generation: 10,
            })
        );

        let bt = NativeCandidate {
            ancestor: 20,
            generation: 20,
            main_volume_candidate: false,
            bluetooth_transport_candidate: true,
            observed_profile: true,
            conflicting_model: false,
            usb: Some(UsbIdentity::for_update_mode(Component::Bluetooth)),
            storage_identities: vec![],
            disks: vec![],
            mount: None,
        };
        assert_eq!(
            Snapshot {
                candidates: vec![bt.clone()],
                incomplete: vec![],
            }
            .auto_detect(),
            AutoDetectSnapshot::Ready(DetectedAttachment {
                component: Component::Bluetooth,
                ancestor: 20,
                generation: 20,
            })
        );

        assert_eq!(
            Snapshot {
                candidates: vec![main.clone(), bt],
                incomplete: vec![],
            }
            .auto_detect(),
            AutoDetectSnapshot::Ambiguous
        );
        assert_eq!(
            Snapshot {
                candidates: vec![main],
                incomplete: vec!["USB properties unavailable".into()],
            }
            .auto_detect(),
            AutoDetectSnapshot::Ambiguous
        );
    }
}
