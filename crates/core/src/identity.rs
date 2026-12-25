//! Shared `GuliKit` multi-device USB identity catalog and conservative device identification.
//!
//! Identification is strictly separate from firmware flashing support: only
//! KK3 Max (`NS39`) is marked [`FlashSupport::Supported`], while all other
//! documented controllers, adapters, and docks are identified for guidance only.

use crate::profile::{ComponentKind, IdentityMatch, UsbId};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::{borrow::Cow, fmt};

/// Shared runtime USB IDs observed across multiple `GuliKit` controller families.
pub const SHARED_RUNTIME_ZHIXU_USB: UsbId = UsbId::new(0x0079, 0x181c);
/// Shared Microsoft Xbox 360 `XInput` runtime USB ID used by multiple `GuliKit` controllers.
pub const SHARED_RUNTIME_XINPUT_USB: UsbId = UsbId::new(0x045e, 0x028e);
/// Shared Nintendo Switch Pro Controller runtime USB ID used by multiple `GuliKit` controllers.
pub const SHARED_RUNTIME_SWITCH_PRO_USB: UsbId = UsbId::new(0x057e, 0x2009);
/// Shared Main mass-storage update USB ID observed on NS39 (`GULI  Disk`) and other controllers.
pub const SHARED_UPDATE_MAIN_USB: UsbId = UsbId::new(0x34d3, 0x1100);
/// Shared Bluetooth SCSI BOT updater USB ID observed on NS39 (`Gamepad`/`Updater`) and siblings.
pub const SHARED_UPDATE_BLUETOOTH_USB: UsbId = UsbId::new(0x8087, 0x1024);
/// Generic ASL normal-mode USB ID reported by NS35 firmware (not unique proof of a `GuliKit` NS35).
pub const NS35_NORMAL_USB: UsbId = UsbId::new(0x343c, 0x0000);
/// Generic ASL bootloader USB ID reported by NS35 firmware (not unique proof of a `GuliKit` NS35).
pub const NS35_BOOTLOADER_USB: UsbId = UsbId::new(0x1f29, 0x0000);

/// High-level hardware category in the `GuliKit` product catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductCategory {
    Controller,
    Adapter,
    Dock,
}

impl fmt::Display for ProductCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Controller => "controller",
            Self::Adapter => "adapter",
            Self::Dock => "dock",
        })
    }
}

/// Whether the current native updater supports flashing firmware to this product.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlashSupport {
    /// Native updater flashing is supported (`NS39` KK3 Max only).
    Supported,
    /// Product can be identified and guided, but flashing is unsupported in this updater.
    Unsupported,
}

impl FlashSupport {
    /// Return `true` only when native firmware flashing is supported for this product.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        match self {
            Self::Supported => true,
            Self::Unsupported => false,
        }
    }
}

/// USB mode in which a device was observed or that an update component targets.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionMode {
    Runtime,
    UpdateMode(ComponentKind),
}

impl fmt::Display for ConnectionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime => f.write_str("runtime"),
            Self::UpdateMode(component) => write!(f, "update_mode({component})"),
        }
    }
}

/// Transport used to deliver a firmware image to a product component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateTransport {
    /// Virtual FAT mass-storage drive root `.bin` copy.
    MassStorageVolume,
    /// Vendor SCSI BOT commands F0/F1/F2 (`8087:1024`).
    VendorScsiBot,
    /// Vendor USB EP0 control transfers (`NS35` Switch 2 Dock, never a mass-storage copy).
    VendorUsbControl,
}

/// Rule matching a mounted FAT update-mode volume label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeMatchRule {
    /// ASCII case-insensitive exact trimmed match (e.g. `"GuliKit"`, `"GuliKit BT"`).
    Exact(&'static str),
    /// ASCII case-insensitive match when trimmed label equals prefix or starts with `<prefix> `.
    Prefix(&'static str),
}

impl VolumeMatchRule {
    /// Return `true` when `label` satisfies this volume-label rule.
    #[must_use]
    pub fn matches(self, label: &str) -> bool {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            return false;
        }
        match self {
            Self::Exact(expected) => trimmed.eq_ignore_ascii_case(expected),
            Self::Prefix(prefix) => {
                if trimmed.eq_ignore_ascii_case(prefix) {
                    return true;
                }
                trimmed.len() > prefix.len()
                    && trimmed.is_char_boundary(prefix.len())
                    && trimmed[..prefix.len()].eq_ignore_ascii_case(prefix)
                    && trimmed.as_bytes()[prefix.len()] == b' '
            }
        }
    }

    /// Return the expected base volume label for user-facing diagnostics.
    #[must_use]
    pub const fn expected_label(self) -> &'static str {
        match self {
            Self::Exact(expected) | Self::Prefix(expected) => expected,
        }
    }
}

impl<'de> Deserialize<'de> for VolumeMatchRule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "snake_case")]
        enum Repr {
            Exact(String),
            Prefix(String),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Exact(label) => {
                const KNOWN_EXACT: &[&str] =
                    &["GuliKit", "GuliKit BT", "GuliKitPC05", "Gulikit Dg3"];
                KNOWN_EXACT
                    .iter()
                    .copied()
                    .find(|known| known.eq_ignore_ascii_case(&label))
                    .map(Self::Exact)
                    .ok_or_else(|| {
                        de::Error::custom(format!("unknown exact volume match rule '{label}'"))
                    })
            }
            Repr::Prefix(prefix) => {
                if prefix.eq_ignore_ascii_case("GuliKit") {
                    Ok(Self::Prefix("GuliKit"))
                } else {
                    Err(de::Error::custom(format!(
                        "unknown prefix volume match rule '{prefix}'"
                    )))
                }
            }
        }
    }
}

/// How installed firmware version is read back for a component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionReadbackSource {
    /// Strict `GULI.TXT` required (`ns39` Main); missing or corrupt is an error.
    RequiredGuliTxt,
    /// Reads `GULI.TXT` if present, otherwise extracts version suffix from volume label, else `"unknown"`.
    GuliTxtOrVolumeLabel,
    /// Reads `GULI.TXT` if present; fails if corrupt; `"unknown"` if missing.
    OptionalDriveFile,
    /// No documented version file; still reads `GULI.TXT` if present, `"unknown"` if missing.
    NoneOnVolume,
    /// Vendor SCSI BOT `F1` version readback.
    VendorScsiF1,
    /// No version readback supported (`ns35` Switch 2 Dock).
    Unavailable,
}

/// Expected device behavior after a firmware image finishes transferring.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostFlashBehavior {
    /// Security-zone controllers requiring a normal boot before checking the updated version.
    NormalBootBeforeVerify,
    /// Auto power-off or reboot with no normal-boot-before-verify note.
    AutoDisconnectOnly,
    /// SCSI BOT Bluetooth update: power cycle and re-enter update mode to verify.
    PowerCycleAndReenter,
    /// Vendor USB control transfer updater (`ns35` Dock).
    VendorControlOnly,
}

/// Normalized token-boundary rules that a firmware basename must satisfy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct FilenameRule {
    /// Normalized token phrases; at least one must match the firmware basename.
    pub required_any: &'static [&'static str],
    /// When non-empty, at least one normalized component token phrase must also match.
    pub required_component_any: &'static [&'static str],
    /// Normalized token phrases; none may match the firmware basename.
    pub forbidden_any: &'static [&'static str],
}

/// Firmware component and vendor update-mode entry instructions for a catalog product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ComponentSpec {
    pub component: ComponentKind,
    pub entry_instructions: &'static str,
    pub expected_volume_label: Option<&'static str>,
    pub update_notes: &'static str,
    pub transport: UpdateTransport,
    pub volume_rule: Option<VolumeMatchRule>,
    pub version_readback: VersionReadbackSource,
    pub post_flash: PostFlashBehavior,
    pub filename_rule: FilenameRule,
    pub prerequisite_main_version: Option<&'static str>,
    pub post_update_calibration: Option<&'static str>,
    pub bt_signature: Option<[u8; 16]>,
}

impl ComponentSpec {
    /// Return `true` when a Bluetooth slot flashes over mass-storage transport
    /// instead of Vendor SCSI BOT (`8087:1024`).
    #[must_use]
    pub const fn uses_mass_storage_override(&self, slot: crate::package::Component) -> bool {
        match (self.transport, slot) {
            (UpdateTransport::MassStorageVolume, crate::package::Component::Bluetooth) => true,
            (UpdateTransport::MassStorageVolume, crate::package::Component::Main)
            | (UpdateTransport::VendorScsiBot | UpdateTransport::VendorUsbControl, _) => false,
        }
    }

    /// Return `true` when a missing `GULI.TXT` version file is permitted for this component.
    #[must_use]
    pub const fn allows_missing_version_file(&self) -> bool {
        matches!(
            self.version_readback,
            VersionReadbackSource::GuliTxtOrVolumeLabel
                | VersionReadbackSource::OptionalDriveFile
                | VersionReadbackSource::NoneOnVolume
        )
    }

    /// Validate that this component uses mass-storage transport and that an observed label matches.
    ///
    /// # Errors
    /// Returns an actionable error when the component does not use mass-storage transport,
    /// declares no volume-label rule, or observes a label that does not match [`Self::volume_rule`].
    pub fn check_volume_label(&self, volume_label: Option<&str>) -> Result<(), String> {
        match self.transport {
            UpdateTransport::MassStorageVolume => {}
            UpdateTransport::VendorScsiBot => {
                return Err(format!(
                    "{} update uses Vendor SCSI BOT (8087:1024), not a mass-storage update volume",
                    self.component
                ));
            }
            UpdateTransport::VendorUsbControl => {
                return Err(format!(
                    "{} update uses vendor USB EP0 control transfers, not a mass-storage update volume",
                    self.component
                ));
            }
        }
        let rule = self.volume_rule.ok_or_else(|| {
            format!(
                "{} component has no mass-storage volume-label rule configured",
                self.component
            )
        })?;
        let Some(label) = volume_label else {
            return Ok(());
        };
        if rule.matches(label) {
            return Ok(());
        }
        let expected = self
            .expected_volume_label
            .unwrap_or_else(|| rule.expected_label());
        Err(format!(
            "mounted volume label '{label}' does not match expected '{expected}' for {} update",
            self.component
        ))
    }

    /// Extract a version suffix from a matching prefixed volume label (e.g. `"GuliKit 4.8"` -> `Some("4.8")`).
    #[must_use]
    pub fn extract_volume_label_version(&self, volume_label: &str) -> Option<String> {
        if self.version_readback != VersionReadbackSource::GuliTxtOrVolumeLabel {
            return None;
        }
        let Some(VolumeMatchRule::Prefix(prefix)) = self.volume_rule else {
            return None;
        };
        let trimmed = volume_label.trim();
        if trimmed.len() <= prefix.len()
            || !trimmed.is_char_boundary(prefix.len())
            || !trimmed[..prefix.len()].eq_ignore_ascii_case(prefix)
            || trimmed.as_bytes()[prefix.len()] != b' '
        {
            return None;
        }
        let suffix = trimmed[prefix.len() + 1..].trim();
        let candidate = suffix
            .strip_prefix('v')
            .or_else(|| suffix.strip_prefix('V'))
            .unwrap_or(suffix);
        if candidate.is_empty()
            || !candidate.bytes().next()?.is_ascii_digit()
            || candidate.ends_with('.')
            || candidate.contains("..")
            || !candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.')
        {
            return None;
        }
        Some(candidate.to_owned())
    }

    /// Validate a firmware filename (using only its basename) against [`Self::filename_rule`].
    ///
    /// # Errors
    /// Returns a user-facing error if the basename contains a forbidden token or lacks a required token.
    pub fn check_firmware_filename(&self, filename: &str) -> Result<(), String> {
        let base = filename
            .rsplit(['/', '\\'])
            .find(|part| !part.is_empty())
            .unwrap_or(filename);
        let normalized = normalize_text(base);
        if let Some(forbidden) = self
            .filename_rule
            .forbidden_any
            .iter()
            .copied()
            .find(|phrase| has_phrase(&normalized, phrase))
        {
            return Err(format!(
                "firmware file '{base}' does not match this component (contains '{forbidden}')"
            ));
        }
        if !self.filename_rule.required_any.is_empty()
            && !self
                .filename_rule
                .required_any
                .iter()
                .any(|phrase| has_phrase(&normalized, phrase))
        {
            let expected = self.filename_rule.required_any.join(", ");
            return Err(format!(
                "firmware file '{base}' does not match expected model tokens ({expected})"
            ));
        }
        if !self.filename_rule.required_component_any.is_empty()
            && !self
                .filename_rule
                .required_component_any
                .iter()
                .any(|phrase| has_phrase(&normalized, phrase))
        {
            let expected = self.filename_rule.required_component_any.join(", ");
            return Err(format!(
                "firmware file '{base}' does not match expected {} tokens ({expected})",
                self.component
            ));
        }
        Ok(())
    }

    /// Refuse an update when a documented prerequisite Main version is known and strictly too old.
    ///
    /// # Errors
    /// Returns a user-facing error if `installed_main` cannot be parsed as numeric `major.minor`
    /// or is strictly below [`Self::prerequisite_main_version`].
    pub fn check_prerequisite_main_version(
        &self,
        installed_main: Option<&str>,
    ) -> Result<(), String> {
        let Some(required) = self.prerequisite_main_version else {
            return Ok(());
        };
        let Some(installed) = installed_main
            .map(str::trim)
            .filter(|value| !value.is_empty() && !value.eq_ignore_ascii_case("unknown"))
        else {
            return Ok(());
        };
        let required_parsed = parse_major_minor(required).ok_or_else(|| {
            format!("invalid prerequisite Main version specification '{required}'")
        })?;
        let installed_parsed = parse_major_minor(installed).ok_or_else(|| {
            format!(
                "cannot verify prerequisite Main V{required} from version '{installed}' before updating {}",
                self.component
            )
        })?;
        if installed_parsed < required_parsed {
            return Err(format!(
                "Main firmware V{required} or higher is required before updating {} (installed Main version is V{installed})",
                self.component
            ));
        }
        Ok(())
    }
}

fn parse_major_minor(text: &str) -> Option<(u32, u32)> {
    let trimmed = text.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let (major, minor) = stripped.split_once('.')?;
    if major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// Known USB evidence pattern for a catalog product, with shared-ID honesty.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UsbEvidencePattern {
    pub usb: UsbId,
    pub mode: ConnectionMode,
    /// True when the VID:PID is shared across multiple models and cannot identify one alone.
    pub shared_across_models: bool,
    pub manufacturer: Option<&'static str>,
    pub product_string: Option<&'static str>,
    pub storage_vendor: Option<&'static str>,
    pub storage_product: Option<&'static str>,
    pub volume_label: Option<&'static str>,
    pub note: &'static str,
}

/// Catalog entry for one documented `GuliKit` controller, adapter, or dock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CatalogEntry {
    pub id: &'static str,
    pub archive_slug: &'static str,
    pub display_name: &'static str,
    pub model_code: Option<&'static str>,
    pub family: &'static str,
    pub category: ProductCategory,
    pub flash_support: FlashSupport,
    pub components: &'static [ComponentSpec],
    pub usb_evidence: &'static [UsbEvidencePattern],
    pub notes: Option<&'static str>,
}

/// Read-only USB and storage observation captured from a connected host device.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UsbDeviceObservation {
    pub ancestor: u64,
    pub generation: u64,
    pub usb: UsbId,
    pub manufacturer: Option<String>,
    pub product_string: Option<String>,
    pub bcd_device: Option<u16>,
    pub storage_vendor: Option<String>,
    pub storage_product: Option<String>,
    pub volume_label: Option<String>,
}

/// Identification outcome for one physical USB attachment (`ancestor`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceIdentification {
    /// Unambiguous evidence identifies a single catalog product.
    Exact {
        ancestor: u64,
        generation: u64,
        usb: UsbId,
        mode: Option<ConnectionMode>,
        product_id: Cow<'static, str>,
        flash_support: FlashSupport,
    },
    /// Observed USB/volume evidence matches multiple products and requires explicit selection.
    FamilyAmbiguous {
        ancestor: u64,
        generation: u64,
        usb: UsbId,
        mode: Option<ConnectionMode>,
        family: Cow<'static, str>,
        candidate_ids: Vec<Cow<'static, str>>,
        reason: Cow<'static, str>,
    },
    /// Observed strings, volumes, or modes contradict one another.
    Conflicting {
        ancestor: u64,
        generation: u64,
        usb: UsbId,
        mode: Option<ConnectionMode>,
        candidate_ids: Vec<Cow<'static, str>>,
        reason: Cow<'static, str>,
    },
    /// Observed evidence matches no documented `GuliKit` product pattern.
    Unknown {
        ancestor: u64,
        generation: u64,
        usb: UsbId,
    },
}

impl DeviceIdentification {
    /// Physical USB ancestor identifier for this attachment.
    #[must_use]
    pub const fn ancestor(&self) -> u64 {
        match self {
            Self::Exact { ancestor, .. }
            | Self::FamilyAmbiguous { ancestor, .. }
            | Self::Conflicting { ancestor, .. }
            | Self::Unknown { ancestor, .. } => *ancestor,
        }
    }

    /// Observation generation identifier for this attachment.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        match self {
            Self::Exact { generation, .. }
            | Self::FamilyAmbiguous { generation, .. }
            | Self::Conflicting { generation, .. }
            | Self::Unknown { generation, .. } => *generation,
        }
    }

    /// Observed USB vendor/product identifier pair.
    #[must_use]
    pub const fn usb(&self) -> UsbId {
        match self {
            Self::Exact { usb, .. }
            | Self::FamilyAmbiguous { usb, .. }
            | Self::Conflicting { usb, .. }
            | Self::Unknown { usb, .. } => *usb,
        }
    }

    /// Resolved connection mode, when known.
    #[must_use]
    pub const fn mode(&self) -> Option<&ConnectionMode> {
        match self {
            Self::Exact { mode, .. }
            | Self::FamilyAmbiguous { mode, .. }
            | Self::Conflicting { mode, .. } => mode.as_ref(),
            Self::Unknown { .. } => None,
        }
    }

    /// Whether flashing is supported for this identification (`Supported` only for exact `NS39`).
    #[must_use]
    pub const fn flash_support(&self) -> FlashSupport {
        match self {
            Self::Exact { flash_support, .. } => *flash_support,
            Self::FamilyAmbiguous { .. } | Self::Conflicting { .. } | Self::Unknown { .. } => {
                FlashSupport::Unsupported
            }
        }
    }

    /// Look up the matching [`CatalogEntry`] when identification is [`Self::Exact`].
    #[must_use]
    pub fn catalog_entry(&self) -> Option<&'static CatalogEntry> {
        match self {
            Self::Exact { product_id, .. } => DeviceCatalog::shared().get(product_id),
            Self::FamilyAmbiguous { .. } | Self::Conflicting { .. } | Self::Unknown { .. } => None,
        }
    }

    /// Convert to [`IdentityMatch`] from [`crate::profile`] for compatibility evaluation.
    #[must_use]
    pub fn to_identity_match(&self) -> IdentityMatch {
        match self {
            Self::Exact { product_id, .. } => IdentityMatch::Exact {
                profile_id: product_id.clone(),
            },
            Self::FamilyAmbiguous {
                family,
                candidate_ids,
                ..
            } => IdentityMatch::FamilyAmbiguous {
                family: family.clone(),
                candidate_profile_ids: candidate_ids.clone(),
            },
            Self::Conflicting { reason, .. } => IdentityMatch::Conflicting {
                reason: reason.clone(),
            },
            Self::Unknown { .. } => IdentityMatch::Unknown,
        }
    }
}

/// Top-level result of classifying connected USB observations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentificationReport {
    NoDevice,
    Single(DeviceIdentification),
    MultipleDevices(Vec<DeviceIdentification>),
}

/// Fresh update-mode attachment binding with optional advisory runtime context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateAttachmentBinding {
    /// Whether `update_attachment` required fresh binding rather than reusing a prior runtime match.
    pub fresh_binding_required: bool,
    /// Always `false` across mode/attachment transitions: never assumes same physical unit.
    pub assumed_same_physical_unit: bool,
    /// Optional identification of the prior runtime observation; purely advisory.
    pub prior_runtime_hint: Option<DeviceIdentification>,
    /// Independent identification computed solely from the update-mode attachment.
    pub update_identification: DeviceIdentification,
}

/// Shared catalog of all 22 documented `GuliKit` controllers, adapters, and docks.
///
/// ```
/// use gulikit_core::identity::{
///     DeviceCatalog, DeviceIdentification, FlashSupport, IdentificationReport,
///     SHARED_UPDATE_MAIN_USB, UsbDeviceObservation, identify_connected,
/// };
///
/// assert_eq!(DeviceCatalog::shared().entries().len(), 22);
/// assert_eq!(identify_connected(&[]), IdentificationReport::NoDevice);
///
/// let shared_main = UsbDeviceObservation {
///     ancestor: 1,
///     generation: 1,
///     usb: SHARED_UPDATE_MAIN_USB,
///     manufacturer: None,
///     product_string: None,
///     bcd_device: None,
///     storage_vendor: Some("GULI".into()),
///     storage_product: Some("Disk".into()),
///     volume_label: Some("GuliKit".into()),
/// };
/// assert!(matches!(
///     identify_connected(&[shared_main]),
///     IdentificationReport::Single(DeviceIdentification::FamilyAmbiguous { .. })
/// ));
/// ```
#[derive(Debug)]
pub struct DeviceCatalog {
    entries: &'static [CatalogEntry],
}

static SHARED_CATALOG: DeviceCatalog = DeviceCatalog { entries: &CATALOG };

impl DeviceCatalog {
    /// Return the shared catalog covering all 22 documented `GuliKit` products.
    #[must_use]
    pub const fn shared() -> &'static Self {
        &SHARED_CATALOG
    }

    /// Return all catalog entries.
    #[must_use]
    pub const fn entries(&self) -> &'static [CatalogEntry] {
        self.entries
    }

    /// Look up one catalog entry by product identifier.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&'static CatalogEntry> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// Look up one catalog entry by its firmware archive namespace slug.
    #[must_use]
    pub fn get_by_archive_slug(&self, slug: &str) -> Option<&'static CatalogEntry> {
        self.entries.iter().find(|entry| entry.archive_slug == slug)
    }

    /// Look up one catalog entry by either its catalog ID or its firmware archive slug.
    #[must_use]
    pub fn resolve_id_or_slug(&self, id_or_slug: &str) -> Option<&'static CatalogEntry> {
        self.get(id_or_slug)
            .or_else(|| self.get_by_archive_slug(id_or_slug))
    }

    /// Iterate over catalog entries in `category`.
    pub fn by_category(
        &self,
        category: ProductCategory,
    ) -> impl Iterator<Item = &'static CatalogEntry> {
        self.entries
            .iter()
            .filter(move |entry| entry.category == category)
    }

    /// Iterate over catalog entries belonging to `family`.
    pub fn by_family<'a>(&'a self, family: &'a str) -> impl Iterator<Item = &'static CatalogEntry> {
        self.entries
            .iter()
            .filter(move |entry| entry.family == family)
    }

    /// Iterate over catalog entries declaring `model_code` (case-insensitive).
    pub fn by_model_code<'a>(
        &'a self,
        model_code: &'a str,
    ) -> impl Iterator<Item = &'static CatalogEntry> {
        self.entries.iter().filter(move |entry| {
            entry
                .model_code
                .is_some_and(|code| code.eq_ignore_ascii_case(model_code))
        })
    }

    /// Iterate strictly over entries with [`FlashSupport::Supported`].
    pub fn supported_for_flashing(&self) -> impl Iterator<Item = &'static CatalogEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.flash_support.is_supported())
    }

    /// Identify all connected USB observations grouped by physical `ancestor`.
    #[must_use]
    pub fn identify_connected(
        &self,
        observations: &[UsbDeviceObservation],
    ) -> IdentificationReport {
        if observations.is_empty() {
            return IdentificationReport::NoDevice;
        }

        let mut groups: Vec<(u64, Vec<&UsbDeviceObservation>)> = Vec::new();
        for observation in observations {
            if let Some((_, group)) = groups
                .iter_mut()
                .find(|(ancestor, _)| *ancestor == observation.ancestor)
            {
                group.push(observation);
            } else {
                groups.push((observation.ancestor, vec![observation]));
            }
        }

        let mut identifications: Vec<DeviceIdentification> = groups
            .into_iter()
            .map(|(_, group)| self.identify_ancestor_group(&group))
            .collect();

        if identifications.len() == 1 {
            IdentificationReport::Single(identifications.remove(0))
        } else {
            IdentificationReport::MultipleDevices(identifications)
        }
    }

    /// Identify a single USB observation independently of other attachments.
    #[must_use]
    pub fn identify_observation(&self, observation: &UsbDeviceObservation) -> DeviceIdentification {
        let usb_mode = infer_mode_from_observation(observation);
        let volume_matches = match_volume_label(observation.volume_label.as_deref());
        let text_evidence = match_text_evidence(observation);

        if let Some(reason) = text_evidence.conflict {
            return DeviceIdentification::Conflicting {
                ancestor: observation.ancestor,
                generation: observation.generation,
                usb: observation.usb,
                mode: usb_mode,
                candidate_ids: text_evidence
                    .candidates
                    .iter()
                    .map(|id| Cow::Borrowed(*id))
                    .collect(),
                reason,
            };
        }

        if let Some(reason) = volume_matches.conflict {
            return DeviceIdentification::Conflicting {
                ancestor: observation.ancestor,
                generation: observation.generation,
                usb: observation.usb,
                mode: usb_mode,
                candidate_ids: volume_matches
                    .candidates
                    .iter()
                    .map(|id| Cow::Borrowed(*id))
                    .collect(),
                reason,
            };
        }

        if let Some(conflict) = check_cross_evidence_conflict(
            self,
            observation,
            usb_mode.as_ref(),
            &text_evidence.candidates,
            &volume_matches.candidates,
        ) {
            return conflict;
        }

        if !text_evidence.candidates.is_empty() {
            return resolve_candidates(
                self,
                observation,
                usb_mode,
                &text_evidence.candidates,
                text_evidence.shared_family_hint,
                "product string matches multiple GuliKit models sharing this code",
            );
        }

        if !volume_matches.candidates.is_empty() {
            return resolve_candidates(
                self,
                observation,
                usb_mode,
                &volume_matches.candidates,
                volume_matches.shared_family_hint,
                "update volume label is shared across multiple GuliKit models",
            );
        }

        let shared_usb_candidates = candidates_for_shared_usb(self, observation.usb);
        if !shared_usb_candidates.is_empty() {
            let reason = if observation.usb == NS35_NORMAL_USB
                || observation.usb == NS35_BOOTLOADER_USB
            {
                Cow::Owned(format!(
                    "USB ID {} is a generic ASL chip-vendor default and does not prove this is a GuliKit NS35; explicit user confirmation is required",
                    observation.usb
                ))
            } else {
                Cow::Owned(format!(
                    "USB ID {} is shared across GuliKit models and requires unambiguous model evidence",
                    observation.usb
                ))
            };
            return DeviceIdentification::FamilyAmbiguous {
                ancestor: observation.ancestor,
                generation: observation.generation,
                usb: observation.usb,
                mode: usb_mode,
                family: family_for_candidates(self, &shared_usb_candidates, None),
                candidate_ids: shared_usb_candidates
                    .iter()
                    .map(|id| Cow::Borrowed(*id))
                    .collect(),
                reason,
            };
        }

        DeviceIdentification::Unknown {
            ancestor: observation.ancestor,
            generation: observation.generation,
            usb: observation.usb,
        }
    }

    fn identify_ancestor_group(&self, group: &[&UsbDeviceObservation]) -> DeviceIdentification {
        let first = group[0];
        if group
            .iter()
            .any(|obs| obs.generation != first.generation || obs.usb != first.usb)
        {
            return DeviceIdentification::Conflicting {
                ancestor: first.ancestor,
                generation: first.generation,
                usb: first.usb,
                mode: infer_mode_from_observation(first),
                candidate_ids: Vec::new(),
                reason: Cow::Borrowed(
                    "multiple observations for the same USB ancestor disagree on generation or USB ID",
                ),
            };
        }

        let per_obs: Vec<DeviceIdentification> = group
            .iter()
            .map(|obs| self.identify_observation(obs))
            .collect();

        if let Some(conflict) = per_obs
            .iter()
            .find(|ident| matches_conflicting(ident))
            .cloned()
        {
            return conflict;
        }

        let mut exact_ids: Vec<&'static str> = Vec::new();
        let mut exact_mode: Option<ConnectionMode> = None;
        for ident in &per_obs {
            if let DeviceIdentification::Exact {
                product_id, mode, ..
            } = ident
            {
                if !exact_ids.iter().any(|existing| existing == product_id)
                    && let Some(entry) = self.get(product_id)
                {
                    exact_ids.push(entry.id);
                }
                if exact_mode.is_none() {
                    exact_mode.clone_from(mode);
                }
            }
        }

        if exact_ids.len() > 1 {
            return DeviceIdentification::Conflicting {
                ancestor: first.ancestor,
                generation: first.generation,
                usb: first.usb,
                mode: exact_mode.or_else(|| infer_mode_from_observation(first)),
                candidate_ids: exact_ids.into_iter().map(Cow::Borrowed).collect(),
                reason: Cow::Borrowed(
                    "observations on the same USB ancestor identify conflicting models",
                ),
            };
        }

        if let [single_id] = exact_ids.as_slice() {
            return self.reconcile_single_exact(first, single_id, exact_mode, group, &per_obs);
        }

        self.intersect_ambiguous(first, per_obs)
    }

    fn reconcile_single_exact(
        &self,
        first: &UsbDeviceObservation,
        single_id: &'static str,
        exact_mode: Option<ConnectionMode>,
        group: &[&UsbDeviceObservation],
        per_obs: &[DeviceIdentification],
    ) -> DeviceIdentification {
        let entry = self
            .get(single_id)
            .expect("exact product_id always exists in catalog");
        for (obs, ident) in group.iter().zip(per_obs.iter()) {
            let obs_mode = infer_mode_from_observation(obs);
            if matches_mode_conflict(entry, obs, obs_mode.as_ref()) {
                return DeviceIdentification::Conflicting {
                    ancestor: first.ancestor,
                    generation: first.generation,
                    usb: first.usb,
                    mode: exact_mode.or_else(|| infer_mode_from_observation(first)),
                    candidate_ids: vec![Cow::Borrowed(single_id)],
                    reason: Cow::Borrowed(
                        "specific model evidence conflicts with USB mode on the same USB ancestor",
                    ),
                };
            }
            if let DeviceIdentification::FamilyAmbiguous { candidate_ids, .. } = ident {
                let text = match_text_evidence(obs);
                let volume = match_volume_label(obs.volume_label.as_deref());
                let has_explicit_disjoint = (!text.candidates.is_empty()
                    && !text.candidates.contains(&single_id))
                    || (!volume.candidates.is_empty() && !volume.candidates.contains(&single_id))
                    || (!candidate_ids.iter().any(|id| id == single_id)
                        && (!text.candidates.is_empty() || !volume.candidates.is_empty()));
                if has_explicit_disjoint {
                    return DeviceIdentification::Conflicting {
                        ancestor: first.ancestor,
                        generation: first.generation,
                        usb: first.usb,
                        mode: exact_mode.or_else(|| infer_mode_from_observation(first)),
                        candidate_ids: vec![Cow::Borrowed(single_id)],
                        reason: Cow::Borrowed(
                            "specific model evidence conflicts with another observation on the same USB ancestor",
                        ),
                    };
                }
            }
        }
        DeviceIdentification::Exact {
            ancestor: first.ancestor,
            generation: first.generation,
            usb: first.usb,
            mode: exact_mode.or_else(|| infer_mode_from_observation(first)),
            product_id: Cow::Borrowed(entry.id),
            flash_support: entry.flash_support,
        }
    }

    fn intersect_ambiguous(
        &self,
        first: &UsbDeviceObservation,
        per_obs: Vec<DeviceIdentification>,
    ) -> DeviceIdentification {
        if per_obs.len() == 1 {
            return per_obs
                .into_iter()
                .next()
                .unwrap_or(DeviceIdentification::Unknown {
                    ancestor: first.ancestor,
                    generation: first.generation,
                    usb: first.usb,
                });
        }

        let mut ambiguous_intersection: Option<Vec<&'static str>> = None;
        let mut ambiguous_mode: Option<ConnectionMode> = None;
        let mut max_candidate_len: usize = 0;
        let mut first_reason: Option<Cow<'static, str>> = None;
        for ident in &per_obs {
            if let DeviceIdentification::FamilyAmbiguous {
                candidate_ids,
                mode,
                reason,
                ..
            } = ident
            {
                max_candidate_len = max_candidate_len.max(candidate_ids.len());
                let ids: Vec<&'static str> = candidate_ids
                    .iter()
                    .filter_map(|id| self.get(id).map(|entry| entry.id))
                    .collect();
                ambiguous_intersection = Some(match ambiguous_intersection {
                    None => ids,
                    Some(prev) => prev.into_iter().filter(|id| ids.contains(id)).collect(),
                });
                if ambiguous_mode.is_none() {
                    ambiguous_mode.clone_from(mode);
                }
                if first_reason.is_none() {
                    first_reason = Some(reason.clone());
                }
            }
        }

        if let Some(intersected) = ambiguous_intersection {
            if intersected.is_empty() {
                return DeviceIdentification::Conflicting {
                    ancestor: first.ancestor,
                    generation: first.generation,
                    usb: first.usb,
                    mode: ambiguous_mode.or_else(|| infer_mode_from_observation(first)),
                    candidate_ids: Vec::new(),
                    reason: Cow::Borrowed(
                        "observations on the same USB ancestor match disjoint product sets",
                    ),
                };
            }
            if let [single] = intersected.as_slice()
                && max_candidate_len > 1
            {
                let entry = self
                    .get(single)
                    .expect("intersected product id always exists in catalog");
                return DeviceIdentification::Exact {
                    ancestor: first.ancestor,
                    generation: first.generation,
                    usb: first.usb,
                    mode: ambiguous_mode.or_else(|| infer_mode_from_observation(first)),
                    product_id: Cow::Borrowed(entry.id),
                    flash_support: entry.flash_support,
                };
            }
            let reason = if first.usb == NS35_NORMAL_USB || first.usb == NS35_BOOTLOADER_USB {
                first_reason.unwrap_or(Cow::Borrowed(
                    "USB ID is a generic ASL chip-vendor default and does not prove this is a GuliKit NS35; explicit user confirmation is required",
                ))
            } else {
                Cow::Borrowed(
                    "USB evidence matches multiple GuliKit models and requires explicit selection",
                )
            };
            return DeviceIdentification::FamilyAmbiguous {
                ancestor: first.ancestor,
                generation: first.generation,
                usb: first.usb,
                mode: ambiguous_mode.or_else(|| infer_mode_from_observation(first)),
                family: family_for_candidates(self, &intersected, None),
                candidate_ids: intersected.into_iter().map(Cow::Borrowed).collect(),
                reason,
            };
        }

        per_obs
            .into_iter()
            .next()
            .unwrap_or(DeviceIdentification::Unknown {
                ancestor: first.ancestor,
                generation: first.generation,
                usb: first.usb,
            })
    }
}

/// Identify all connected USB observations using [`DeviceCatalog::shared`].
#[must_use]
pub fn identify_connected(observations: &[UsbDeviceObservation]) -> IdentificationReport {
    DeviceCatalog::shared().identify_connected(observations)
}

/// Return `true` when `update_attachment` cannot reuse a prior `runtime` binding.
///
/// Normal-mode identification is optional: when `runtime` is `None`, or when any
/// of `(ancestor, generation, usb)` or observed fields differ, a fresh binding
/// from `update_attachment` is required and no same-unit assumption is made.
#[must_use]
pub fn update_attachment_requires_fresh_binding(
    runtime: Option<&UsbDeviceObservation>,
    update_attachment: &UsbDeviceObservation,
) -> bool {
    runtime.is_none_or(|rt| {
        rt.ancestor != update_attachment.ancestor
            || rt.generation != update_attachment.generation
            || rt.usb != update_attachment.usb
            || rt != update_attachment
    })
}

/// Bind an update-mode attachment independently of any optional normal-mode observation.
///
/// Normal-mode identification is never required (`runtime` may be `None`), and any
/// prior runtime identification is kept strictly advisory so an ambiguous update
/// attachment is never silently promoted to an earlier runtime model.
#[must_use]
pub fn rebind_update_attachment(
    runtime: Option<&UsbDeviceObservation>,
    update_attachment: &UsbDeviceObservation,
) -> UpdateAttachmentBinding {
    let catalog = DeviceCatalog::shared();
    UpdateAttachmentBinding {
        fresh_binding_required: update_attachment_requires_fresh_binding(
            runtime,
            update_attachment,
        ),
        assumed_same_physical_unit: false,
        prior_runtime_hint: runtime.map(|obs| catalog.identify_observation(obs)),
        update_identification: catalog.identify_observation(update_attachment),
    }
}

const fn matches_conflicting(ident: &DeviceIdentification) -> bool {
    match ident {
        DeviceIdentification::Conflicting { .. } => true,
        DeviceIdentification::Exact { .. }
        | DeviceIdentification::FamilyAmbiguous { .. }
        | DeviceIdentification::Unknown { .. } => false,
    }
}

struct MatchOutcome {
    candidates: Vec<&'static str>,
    shared_family_hint: Option<&'static str>,
    conflict: Option<Cow<'static, str>>,
}

impl MatchOutcome {
    const fn empty() -> Self {
        Self {
            candidates: Vec::new(),
            shared_family_hint: None,
            conflict: None,
        }
    }
}

fn infer_mode_from_observation(observation: &UsbDeviceObservation) -> Option<ConnectionMode> {
    if let Some(label) = observation.volume_label.as_deref() {
        let lower = label.trim().to_ascii_lowercase();
        if lower == "gulikitpc05" {
            return Some(ConnectionMode::UpdateMode(ComponentKind::Other(
                Cow::Borrowed("receiver"),
            )));
        }
        if lower == "gulikit dg3" {
            return Some(ConnectionMode::UpdateMode(ComponentKind::Other(
                Cow::Borrowed("adapter"),
            )));
        }
        if lower == "gulikit bt" {
            return Some(ConnectionMode::UpdateMode(ComponentKind::Bluetooth));
        }
        if lower == "gulikit" || lower.starts_with("gulikit ") {
            return Some(ConnectionMode::UpdateMode(ComponentKind::Main));
        }
    }

    if observation.usb == SHARED_UPDATE_MAIN_USB {
        return Some(ConnectionMode::UpdateMode(ComponentKind::Main));
    }
    if observation.usb == SHARED_UPDATE_BLUETOOTH_USB {
        return Some(ConnectionMode::UpdateMode(ComponentKind::Bluetooth));
    }
    if observation.usb == NS35_NORMAL_USB {
        return Some(ConnectionMode::Runtime);
    }
    if observation.usb == NS35_BOOTLOADER_USB {
        return Some(ConnectionMode::UpdateMode(ComponentKind::Other(
            Cow::Borrowed("dock"),
        )));
    }
    if observation.usb == SHARED_RUNTIME_ZHIXU_USB
        || observation.usb == SHARED_RUNTIME_XINPUT_USB
        || observation.usb == SHARED_RUNTIME_SWITCH_PRO_USB
    {
        return Some(ConnectionMode::Runtime);
    }

    if observation
        .storage_vendor
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("gamepad"))
        && observation
            .storage_product
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("updater"))
    {
        return Some(ConnectionMode::UpdateMode(ComponentKind::Bluetooth));
    }

    if observation
        .storage_vendor
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("guli"))
        && observation
            .storage_product
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("disk"))
    {
        return Some(ConnectionMode::UpdateMode(ComponentKind::Main));
    }

    None
}

fn match_volume_label(label: Option<&str>) -> MatchOutcome {
    let Some(raw) = label else {
        return MatchOutcome::empty();
    };
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return MatchOutcome::empty();
    }

    if lower == "gulikitpc05" {
        return MatchOutcome {
            candidates: vec!["pc05"],
            shared_family_hint: Some("adapter"),
            conflict: None,
        };
    }
    if lower == "gulikit dg3" {
        return MatchOutcome {
            candidates: vec!["kk3-hyperlink-adapter"],
            shared_family_hint: Some("adapter"),
            conflict: None,
        };
    }
    if lower == "gulikit bt" {
        return MatchOutcome {
            candidates: vec!["ns68", "ns69"],
            shared_family_hint: Some("tt"),
            conflict: None,
        };
    }
    if lower == "gulikit" || lower.starts_with("gulikit ") {
        return MatchOutcome {
            candidates: MAIN_VOLUME_CANDIDATE_IDS.to_vec(),
            shared_family_hint: Some("gulikit-msc-update"),
            conflict: None,
        };
    }
    MatchOutcome::empty()
}

fn normalize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        } else if !prev_space {
            out.push(' ');
            prev_space = true;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn has_phrase(normalized: &str, phrase: &str) -> bool {
    let bytes = normalized.as_bytes();
    let needle = phrase.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = normalized[start..].find(phrase) {
        let abs = start + pos;
        let left_ok = abs == 0 || bytes[abs - 1] == b' ';
        let right_idx = abs + needle.len();
        let right_ok = right_idx == bytes.len() || bytes[right_idx] == b' ';
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

struct TextRule {
    id: &'static str,
    any: &'static [&'static str],
    unless: &'static [&'static str],
}

const TEXT_RULES: &[TextRule] = &[
    TextRule {
        id: "ns39",
        any: &["ns39", "kk3 max", "kk3max"],
        unless: &[],
    },
    TextRule {
        id: "ns38",
        any: &["ns38", "kk3 pro", "kk3pro"],
        unless: &[],
    },
    TextRule {
        id: "kk3-hyperlink-adapter",
        any: &["kk3 hyperlink", "gulikit dg3"],
        unless: &[],
    },
    TextRule {
        id: "kk3-hyperlink-adapter",
        any: &["hyperlink adapter"],
        unless: &["hyperlink 2", "pc05"],
    },
    TextRule {
        id: "ns37",
        any: &["ns37"],
        unless: &[],
    },
    TextRule {
        id: "ns37",
        any: &["kk3"],
        unless: &[
            "kk3 max",
            "kk3max",
            "kk3 pro",
            "kk3pro",
            "kk3 hyperlink",
            "ns38",
            "ns39",
        ],
    },
    TextRule {
        id: "ns09t",
        any: &["ns09t", "kk2t"],
        unless: &[],
    },
    TextRule {
        id: "kingkong-2-pro",
        any: &["kingkong 2 pro", "kingkong2 pro", "kk2 pro"],
        unless: &[],
    },
    TextRule {
        id: "kingkong-2",
        any: &["kingkong 2", "kingkong2", "kk2"],
        unless: &["kingkong 2 pro", "kingkong2 pro", "kk2 pro"],
    },
    TextRule {
        id: "zen-pro",
        any: &["zen pro"],
        unless: &[],
    },
    TextRule {
        id: "kingkong-pro-original",
        any: &["original kingkong pro"],
        unless: &[],
    },
    TextRule {
        id: "kingkong-pro-original",
        any: &["kingkong pro"],
        unless: &["kingkong 2", "kingkong2"],
    },
    TextRule {
        id: "kingkong-original",
        any: &["original kingkong"],
        unless: &[],
    },
    TextRule {
        id: "kingkong-original",
        any: &["kingkong"],
        unless: &[
            "kingkong 2",
            "kingkong2",
            "kingkong pro",
            "original kingkong pro",
        ],
    },
    TextRule {
        id: "ns68",
        any: &["ns68", "tt pro"],
        unless: &[],
    },
    TextRule {
        id: "ns69",
        any: &["ns69", "tt max"],
        unless: &[],
    },
    TextRule {
        id: "es-max",
        any: &["es max"],
        unless: &[],
    },
    TextRule {
        id: "es-pro",
        any: &["es pro"],
        unless: &[],
    },
    TextRule {
        id: "es",
        any: &["es"],
        unless: &["es pro", "es max"],
    },
    TextRule {
        id: "ns59",
        any: &["ns59", "elves 2 pro", "elves2 pro"],
        unless: &[],
    },
    TextRule {
        id: "ns58",
        any: &["ns58"],
        unless: &[],
    },
    TextRule {
        id: "ns58",
        any: &["elves 2", "elves2"],
        unless: &["elves 2 pro", "elves2 pro"],
    },
    TextRule {
        id: "ns19",
        any: &["ns19"],
        unless: &[],
    },
    TextRule {
        id: "ns19",
        any: &["elves pro"],
        unless: &["elves 2", "elves2"],
    },
    TextRule {
        id: "ns18",
        any: &["ns18"],
        unless: &[],
    },
    TextRule {
        id: "ns18",
        any: &["elves"],
        unless: &["elves pro", "elves 2", "elves2"],
    },
    TextRule {
        id: "ns36",
        any: &["ns36", "goku 2", "goku2"],
        unless: &[],
    },
    TextRule {
        id: "pc05",
        any: &["pc05", "hyperlink 2", "hyperlink2"],
        unless: &[],
    },
    TextRule {
        id: "ns35",
        any: &["ns35", "switch 2 dock", "gulikit dock"],
        unless: &[],
    },
];

fn match_text_evidence(observation: &UsbDeviceObservation) -> MatchOutcome {
    let Some(raw_product) = observation.product_string.as_deref() else {
        return MatchOutcome::empty();
    };
    let norm = normalize_text(raw_product);
    if norm.is_empty() {
        return MatchOutcome::empty();
    }

    let mut exact_matches: Vec<&'static str> = Vec::new();
    for rule in TEXT_RULES {
        if rule.any.iter().any(|phrase| has_phrase(&norm, phrase))
            && !rule.unless.iter().any(|phrase| has_phrase(&norm, phrase))
            && !exact_matches.contains(&rule.id)
        {
            exact_matches.push(rule.id);
        }
    }

    let has_ns08 = has_phrase(&norm, "ns08");
    let has_ns09 = has_phrase(&norm, "ns09");

    if exact_matches.len() > 1 {
        return MatchOutcome {
            candidates: exact_matches,
            shared_family_hint: None,
            conflict: Some(Cow::Owned(format!(
                "product string '{raw_product}' references multiple incompatible GuliKit models"
            ))),
        };
    }

    if let [single] = exact_matches.as_slice() {
        let entry = DeviceCatalog::shared()
            .get(single)
            .expect("matched product id exists in catalog");
        if (has_ns08 && entry.model_code != Some("NS08"))
            || (has_ns09 && entry.model_code != Some("NS09"))
        {
            return MatchOutcome {
                candidates: vec![*single],
                shared_family_hint: None,
                conflict: Some(Cow::Owned(format!(
                    "product string '{raw_product}' mixes model name '{}' with an incompatible model code",
                    entry.display_name
                ))),
            };
        }
        return MatchOutcome {
            candidates: vec![*single],
            shared_family_hint: Some(entry.family),
            conflict: None,
        };
    }

    if has_ns08 && has_ns09 {
        return MatchOutcome {
            candidates: vec![
                "kingkong-2",
                "kingkong-2-pro",
                "zen-pro",
                "kingkong-original",
                "kingkong-pro-original",
            ],
            shared_family_hint: None,
            conflict: Some(Cow::Owned(format!(
                "product string '{raw_product}' mixes NS08 and NS09 model codes"
            ))),
        };
    }

    if has_ns08 {
        return MatchOutcome {
            candidates: vec!["kingkong-2", "kingkong-original"],
            shared_family_hint: Some("ns08"),
            conflict: None,
        };
    }

    if has_ns09 {
        return MatchOutcome {
            candidates: vec!["kingkong-2-pro", "zen-pro", "kingkong-pro-original"],
            shared_family_hint: Some("ns09"),
            conflict: None,
        };
    }

    MatchOutcome::empty()
}

fn check_cross_evidence_conflict(
    catalog: &DeviceCatalog,
    observation: &UsbDeviceObservation,
    usb_mode: Option<&ConnectionMode>,
    text_candidates: &[&'static str],
    volume_candidates: &[&'static str],
) -> Option<DeviceIdentification> {
    if observation.usb == SHARED_UPDATE_BLUETOOTH_USB && !volume_candidates.is_empty() {
        return Some(DeviceIdentification::Conflicting {
            ancestor: observation.ancestor,
            generation: observation.generation,
            usb: observation.usb,
            mode: usb_mode.cloned(),
            candidate_ids: volume_candidates
                .iter()
                .map(|id| Cow::Borrowed(*id))
                .collect(),
            reason: Cow::Borrowed(
                "Bluetooth SCSI updater USB ID conflicts with a mounted mass-storage volume label",
            ),
        });
    }

    if !text_candidates.is_empty()
        && !volume_candidates.is_empty()
        && !text_candidates
            .iter()
            .any(|id| volume_candidates.contains(id))
    {
        return Some(DeviceIdentification::Conflicting {
            ancestor: observation.ancestor,
            generation: observation.generation,
            usb: observation.usb,
            mode: usb_mode.cloned(),
            candidate_ids: text_candidates
                .iter()
                .map(|id| Cow::Borrowed(*id))
                .collect(),
            reason: Cow::Borrowed(
                "product string and update volume label point to different GuliKit devices",
            ),
        });
    }

    if text_candidates.len() == 1 {
        let entry = catalog
            .get(text_candidates[0])
            .expect("matched product id exists in catalog");

        if matches_mode_conflict(entry, observation, usb_mode) {
            return Some(DeviceIdentification::Conflicting {
                ancestor: observation.ancestor,
                generation: observation.generation,
                usb: observation.usb,
                mode: usb_mode.cloned(),
                candidate_ids: vec![Cow::Borrowed(entry.id)],
                reason: Cow::Owned(format!(
                    "observed USB mode contradicts documented modes for {}",
                    entry.display_name
                )),
            });
        }
    }

    None
}

fn matches_mode_conflict(
    entry: &CatalogEntry,
    observation: &UsbDeviceObservation,
    usb_mode: Option<&ConnectionMode>,
) -> bool {
    if observation.usb == SHARED_UPDATE_BLUETOOTH_USB {
        return !entry
            .components
            .iter()
            .any(|spec| spec.component == ComponentKind::Bluetooth)
            || entry.family == "tt";
    }
    if observation.usb == SHARED_UPDATE_MAIN_USB {
        return entry.category == ProductCategory::Dock
            || (entry.category == ProductCategory::Controller
                && !entry
                    .components
                    .iter()
                    .any(|spec| spec.component == ComponentKind::Main));
    }
    if matches_controller_runtime_usb(observation.usb) {
        return entry.category == ProductCategory::Dock;
    }
    if let Some(ConnectionMode::UpdateMode(component)) = usb_mode
        && entry.category == ProductCategory::Dock
        && matches_bluetooth_or_main(component)
    {
        return true;
    }
    false
}

const fn matches_controller_runtime_usb(usb: UsbId) -> bool {
    usb.vendor == SHARED_RUNTIME_ZHIXU_USB.vendor && usb.product == SHARED_RUNTIME_ZHIXU_USB.product
        || (usb.vendor == SHARED_RUNTIME_XINPUT_USB.vendor
            && usb.product == SHARED_RUNTIME_XINPUT_USB.product)
        || (usb.vendor == SHARED_RUNTIME_SWITCH_PRO_USB.vendor
            && usb.product == SHARED_RUNTIME_SWITCH_PRO_USB.product)
}

const fn matches_bluetooth_or_main(component: &ComponentKind) -> bool {
    match component {
        ComponentKind::Main | ComponentKind::Bluetooth => true,
        ComponentKind::Other(_) => false,
    }
}

fn resolve_candidates(
    catalog: &DeviceCatalog,
    observation: &UsbDeviceObservation,
    usb_mode: Option<ConnectionMode>,
    candidates: &[&'static str],
    family_hint: Option<&'static str>,
    ambiguity_reason: &'static str,
) -> DeviceIdentification {
    if let [single] = candidates {
        let entry = catalog
            .get(single)
            .expect("candidate product id exists in catalog");
        return DeviceIdentification::Exact {
            ancestor: observation.ancestor,
            generation: observation.generation,
            usb: observation.usb,
            mode: usb_mode,
            product_id: Cow::Borrowed(entry.id),
            flash_support: entry.flash_support,
        };
    }

    DeviceIdentification::FamilyAmbiguous {
        ancestor: observation.ancestor,
        generation: observation.generation,
        usb: observation.usb,
        mode: usb_mode,
        family: family_for_candidates(catalog, candidates, family_hint),
        candidate_ids: candidates.iter().map(|id| Cow::Borrowed(*id)).collect(),
        reason: Cow::Borrowed(ambiguity_reason),
    }
}

fn family_for_candidates(
    catalog: &DeviceCatalog,
    candidates: &[&'static str],
    hint: Option<&'static str>,
) -> Cow<'static, str> {
    if let Some(first_id) = candidates.first()
        && let Some(first_entry) = catalog.get(first_id)
    {
        if candidates.iter().all(|id| {
            catalog
                .get(id)
                .is_some_and(|e| e.family == first_entry.family)
        }) {
            return Cow::Borrowed(first_entry.family);
        }
        if let Some(hint_str) = hint {
            return Cow::Borrowed(hint_str);
        }
        if candidates.iter().all(|id| {
            catalog
                .get(id)
                .is_some_and(|e| e.category == ProductCategory::Controller)
        }) {
            return Cow::Borrowed("gulikit-controller");
        }
    }
    Cow::Borrowed(hint.unwrap_or("gulikit"))
}

fn candidates_for_shared_usb(catalog: &DeviceCatalog, usb: UsbId) -> Vec<&'static str> {
    catalog
        .entries()
        .iter()
        .filter(|entry| entry.usb_evidence.iter().any(|pattern| pattern.usb == usb))
        .map(|entry| entry.id)
        .collect()
}

const RUNTIME_ZHIXU_PATTERN: UsbEvidencePattern = UsbEvidencePattern {
    usb: SHARED_RUNTIME_ZHIXU_USB,
    mode: ConnectionMode::Runtime,
    shared_across_models: true,
    manufacturer: Some("ZhiXu"),
    product_string: Some("GuliKit Controller A"),
    storage_vendor: None,
    storage_product: None,
    volume_label: None,
    note: "Shared GuliKit controller runtime ID; not an exclusive model discriminator.",
};

const RUNTIME_XINPUT_PATTERN: UsbEvidencePattern = UsbEvidencePattern {
    usb: SHARED_RUNTIME_XINPUT_USB,
    mode: ConnectionMode::Runtime,
    shared_across_models: true,
    manufacturer: None,
    product_string: None,
    storage_vendor: None,
    storage_product: None,
    volume_label: None,
    note: "Shared Xbox 360 XInput runtime ID; cannot distinguish GuliKit controller models.",
};

const RUNTIME_SWITCH_PRO_PATTERN: UsbEvidencePattern = UsbEvidencePattern {
    usb: SHARED_RUNTIME_SWITCH_PRO_USB,
    mode: ConnectionMode::Runtime,
    shared_across_models: true,
    manufacturer: None,
    product_string: None,
    storage_vendor: None,
    storage_product: None,
    volume_label: None,
    note: "Shared Switch Pro Controller runtime ID; cannot distinguish GuliKit controller models.",
};

const UPDATE_MAIN_PATTERN: UsbEvidencePattern = UsbEvidencePattern {
    usb: SHARED_UPDATE_MAIN_USB,
    mode: ConnectionMode::UpdateMode(ComponentKind::Main),
    shared_across_models: true,
    manufacturer: None,
    product_string: None,
    storage_vendor: Some("GULI"),
    storage_product: Some("Disk"),
    volume_label: Some("GuliKit"),
    note: "Shared Main mass-storage update ID; observed on NS39 and shared across models.",
};

const UPDATE_BT_PATTERN: UsbEvidencePattern = UsbEvidencePattern {
    usb: SHARED_UPDATE_BLUETOOTH_USB,
    mode: ConnectionMode::UpdateMode(ComponentKind::Bluetooth),
    shared_across_models: true,
    manufacturer: Some("Update"),
    product_string: Some("USB2.0 Device"),
    storage_vendor: Some("Gamepad"),
    storage_product: Some("Updater"),
    volume_label: None,
    note: "Shared Bluetooth SCSI BOT updater ID; observed on NS39 and shared across KK2/KK3/Elves 2 Pro updaters.",
};

const CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE: [UsbEvidencePattern; 4] = [
    RUNTIME_ZHIXU_PATTERN,
    RUNTIME_XINPUT_PATTERN,
    RUNTIME_SWITCH_PRO_PATTERN,
    UPDATE_MAIN_PATTERN,
];

const CONTROLLER_MAIN_BT_AND_RUNTIME_EVIDENCE: [UsbEvidencePattern; 5] = [
    RUNTIME_ZHIXU_PATTERN,
    RUNTIME_XINPUT_PATTERN,
    RUNTIME_SWITCH_PRO_PATTERN,
    UPDATE_MAIN_PATTERN,
    UPDATE_BT_PATTERN,
];

const CONTROLLER_BT_AND_RUNTIME_EVIDENCE: [UsbEvidencePattern; 4] = [
    RUNTIME_ZHIXU_PATTERN,
    RUNTIME_XINPUT_PATTERN,
    RUNTIME_SWITCH_PRO_PATTERN,
    UPDATE_BT_PATTERN,
];

const MAIN_VOLUME_CANDIDATE_IDS: [&str; 20] = [
    "ns39",
    "ns38",
    "ns09t",
    "kingkong-2",
    "kingkong-2-pro",
    "zen-pro",
    "kingkong-original",
    "kingkong-pro-original",
    "ns68",
    "ns69",
    "es",
    "es-pro",
    "es-max",
    "ns18",
    "ns19",
    "ns58",
    "ns59",
    "ns36",
    "pc05",
    "kk3-hyperlink-adapter",
];

const CALIBRATION_ES: &str = "Hold L + R + D-pad Left + B for 6 seconds";
const CALIBRATION_NEW_A: &str = "Hold L + R + D-pad Left + A for 6 seconds";
const CALIBRATION_KK2_VIBRATE: &str = "Hold L + R + D-pad Left + A until it vibrates";

const NS35_NORMAL_PATTERN: UsbEvidencePattern = UsbEvidencePattern {
    usb: NS35_NORMAL_USB,
    mode: ConnectionMode::Runtime,
    shared_across_models: true,
    manufacturer: Some("xxxxxxxx"),
    product_string: Some("USB Type-C Digital AV Adapter"),
    storage_vendor: None,
    storage_product: None,
    volume_label: None,
    note: "Generic ASL chip-vendor default ID observed in NS35 firmware; not unique proof of a GuliKit NS35 — require explicit user confirmation.",
};

const NS35_BOOTLOADER_PATTERN: UsbEvidencePattern = UsbEvidencePattern {
    usb: NS35_BOOTLOADER_USB,
    mode: ConnectionMode::UpdateMode(ComponentKind::Other(Cow::Borrowed("dock"))),
    shared_across_models: true,
    manufacturer: Some("xxxxxxxx"),
    product_string: Some("USB Type-C Digital AV Adapter"),
    storage_vendor: None,
    storage_product: None,
    volume_label: None,
    note: "Generic ASL chip-vendor bootloader ID observed in NS35 firmware; not unique proof of a GuliKit NS35 — require explicit user confirmation.",
};

const NS35_USB_EVIDENCE: [UsbEvidencePattern; 2] = [NS35_NORMAL_PATTERN, NS35_BOOTLOADER_PATTERN];

static CATALOG: [CatalogEntry; 22] = [
    CatalogEntry {
        id: "ns39",
        archive_slug: "kk3-max",
        display_name: "GuliKit KK3 Max (NS39)",
        model_code: Some("NS39"),
        family: "kk3",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Supported,
        components: &[
            ComponentSpec {
                component: ComponentKind::Main,
                entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press A.",
                expected_volume_label: Some("GuliKit"),
                update_notes: "Copy only NS39_KK3_MAX_V5.9.bin to the GuliKit drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
                version_readback: VersionReadbackSource::RequiredGuliTxt,
                post_flash: PostFlashBehavior::NormalBootBeforeVerify,
                filename_rule: FilenameRule {
                    required_any: &["ns39", "kk3 max", "kk3max"],
                    required_component_any: &[],
                    forbidden_any: &["ns38", "ns37", "bt", "bluetooth", "pc05", "dg3", "ns35"],
                },
                prerequisite_main_version: None,
                post_update_calibration: Some(CALIBRATION_NEW_A),
            },
            ComponentSpec {
                component: ComponentKind::Bluetooth,
                entry_instructions: "Power off, connect USB, hold Set (gear) first and press A.",
                expected_volume_label: None,
                update_notes: "Separate Bluetooth update mode using Vendor SCSI BOT (8087:1024).",
                transport: UpdateTransport::VendorScsiBot,
                bt_signature: Some(crate::version::BT_SIGNATURE),
                volume_rule: None,
                version_readback: VersionReadbackSource::VendorScsiF1,
                post_flash: PostFlashBehavior::PowerCycleAndReenter,
                filename_rule: FilenameRule {
                    required_any: &["ns39", "kk3 max", "kk3max"],
                    required_component_any: &["bt", "bluetooth"],
                    forbidden_any: &[
                        "ns37", "ns08", "ns09", "ns09t", "ns68", "ns69", "pc05", "dg3", "ns35",
                        "ns36",
                    ],
                },
                prerequisite_main_version: None,
                post_update_calibration: None,
            },
        ],
        usb_evidence: &CONTROLLER_MAIN_BT_AND_RUNTIME_EVIDENCE,
        notes: Some("Only controller currently supported for native firmware flashing."),
    },
    CatalogEntry {
        id: "ns38",
        archive_slug: "kk3-pro",
        display_name: "GuliKit KK3 Pro (NS38)",
        model_code: Some("NS38"),
        family: "kk3",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[
            ComponentSpec {
                component: ComponentKind::Main,
                entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press A.",
                expected_volume_label: Some("GuliKit"),
                update_notes: "Shares archive with NS39 but requires NS38_KK3_PRO_V5.8.bin.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
                version_readback: VersionReadbackSource::OptionalDriveFile,
                post_flash: PostFlashBehavior::NormalBootBeforeVerify,
                filename_rule: FilenameRule {
                    required_any: &["ns38", "kk3 pro", "kk3pro"],
                    required_component_any: &[],
                    forbidden_any: &["ns39", "ns37", "bt", "bluetooth", "pc05", "dg3", "ns35"],
                },
                prerequisite_main_version: None,
                post_update_calibration: Some(CALIBRATION_NEW_A),
            },
            ComponentSpec {
                component: ComponentKind::Bluetooth,
                entry_instructions: "Power off, connect USB, hold Set (gear) first and press A.",
                expected_volume_label: None,
                update_notes: "Vendor distributes Bluetooth 5.07 as a Windows updater.",
                transport: UpdateTransport::VendorScsiBot,
                bt_signature: Some(crate::version::BT_SIGNATURE),
                volume_rule: None,
                version_readback: VersionReadbackSource::VendorScsiF1,
                post_flash: PostFlashBehavior::PowerCycleAndReenter,
                filename_rule: FilenameRule {
                    required_any: &["ns38", "kk3 pro", "kk3pro"],
                    required_component_any: &["bt", "bluetooth"],
                    forbidden_any: &[
                        "ns37", "ns08", "ns09", "ns09t", "ns68", "ns69", "pc05", "dg3", "ns35",
                        "ns36",
                    ],
                },
                prerequisite_main_version: None,
                post_update_calibration: None,
            },
        ],
        usb_evidence: &CONTROLLER_MAIN_BT_AND_RUNTIME_EVIDENCE,
        notes: Some("Lacks KK3 Max trigger switches; do not flash NS39 Main firmware."),
    },
    CatalogEntry {
        id: "ns37",
        archive_slug: "kk3-ns37",
        display_name: "GuliKit KK3 (NS37)",
        model_code: Some("NS37"),
        family: "kk3",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Bluetooth,
            entry_instructions: "Turn off, then hold Set (gear) while connecting the USB-C-to-A cable.",
            expected_volume_label: None,
            update_notes: "Vendor publishes Bluetooth 3.23 (GuliKit_KK3_NS37_BT_V3.23.exe); no separate Main firmware release.",
            transport: UpdateTransport::VendorScsiBot,
            bt_signature: Some(crate::version::BT_SIGNATURE_NS37),
            volume_rule: None,
            version_readback: VersionReadbackSource::VendorScsiF1,
            post_flash: PostFlashBehavior::PowerCycleAndReenter,
            filename_rule: FilenameRule {
                required_any: &["ns37"],
                required_component_any: &["bt", "bluetooth"],
                forbidden_any: &[
                    "ns39", "ns38", "ns08", "ns09", "ns09t", "ns59", "ns68", "ns69", "pc05", "dg3",
                    "ns35", "ns36",
                ],
            },
            prerequisite_main_version: None,
            post_update_calibration: None,
        }],
        usb_evidence: &CONTROLLER_BT_AND_RUNTIME_EVIDENCE,
        notes: Some("Enters Bluetooth update mode by holding Set while plugging USB."),
    },
    CatalogEntry {
        id: "ns09t",
        archive_slug: "kk2t",
        display_name: "GuliKit KK2T (NS09T)",
        model_code: Some("NS09T"),
        family: "kk2t",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[
            ComponentSpec {
                component: ComponentKind::Main,
                entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press A.",
                expected_volume_label: Some("GuliKit"),
                update_notes: "Copy NS09T_KK2T_V5.8.bin to the GuliKit drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
                version_readback: VersionReadbackSource::OptionalDriveFile,
                post_flash: PostFlashBehavior::NormalBootBeforeVerify,
                filename_rule: FilenameRule {
                    required_any: &["ns09t", "kk2t"],
                    required_component_any: &[],
                    forbidden_any: &["bt", "bluetooth", "ns39", "ns38"],
                },
                prerequisite_main_version: None,
                post_update_calibration: Some(CALIBRATION_NEW_A),
            },
            ComponentSpec {
                component: ComponentKind::Bluetooth,
                entry_instructions: "Power off, connect USB, and press Set (gear) + A together.",
                expected_volume_label: None,
                update_notes: "Vendor distributes Bluetooth 6.06 via KK2T_NS09T_BT_V6.06.exe.",
                transport: UpdateTransport::VendorScsiBot,
                bt_signature: Some(crate::version::BT_SIGNATURE_NS09T),
                volume_rule: None,
                version_readback: VersionReadbackSource::VendorScsiF1,
                post_flash: PostFlashBehavior::PowerCycleAndReenter,
                filename_rule: FilenameRule {
                    required_any: &["ns09t", "kk2t"],
                    required_component_any: &["bt", "bluetooth"],
                    forbidden_any: &[
                        "ns39", "ns38", "ns37", "ns08", "ns09", "ns59", "ns68", "ns69", "pc05",
                        "dg3", "ns35", "ns36",
                    ],
                },
                prerequisite_main_version: None,
                post_update_calibration: None,
            },
        ],
        usb_evidence: &CONTROLLER_MAIN_BT_AND_RUNTIME_EVIDENCE,
        notes: None,
    },
    CatalogEntry {
        id: "kingkong-2",
        archive_slug: "kingkong2",
        display_name: "GuliKit KingKong 2 (NS08)",
        model_code: Some("NS08"),
        family: "kingkong-2",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[
            ComponentSpec {
                component: ComponentKind::Main,
                entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press A.",
                expected_volume_label: Some("GuliKit"),
                update_notes: "Copy only NS08_V5.1.bin to the GuliKit drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
                version_readback: VersionReadbackSource::OptionalDriveFile,
                post_flash: PostFlashBehavior::AutoDisconnectOnly,
                filename_rule: FilenameRule {
                    required_any: &["ns08"],
                    required_component_any: &[],
                    forbidden_any: &["ns09", "ns09t", "bt", "bluetooth"],
                },
                prerequisite_main_version: None,
                post_update_calibration: Some(CALIBRATION_KK2_VIBRATE),
            },
            ComponentSpec {
                component: ComponentKind::Bluetooth,
                entry_instructions: "Power off, connect USB, and press Set (gear) + A together.",
                expected_volume_label: None,
                update_notes: "Requires Main V3.6 or higher before applying Bluetooth 1.19.",
                transport: UpdateTransport::VendorScsiBot,
                bt_signature: Some(crate::version::BT_SIGNATURE),
                volume_rule: None,
                version_readback: VersionReadbackSource::VendorScsiF1,
                post_flash: PostFlashBehavior::PowerCycleAndReenter,
                filename_rule: FilenameRule {
                    required_any: &["ns08", "kingkong2", "kingkong 2"],
                    required_component_any: &["bt", "bluetooth", "kingkong2", "kingkong 2"],
                    forbidden_any: &[
                        "ns09t", "ns39", "ns38", "ns37", "ns59", "ns68", "ns69", "pc05", "dg3",
                        "ns35", "ns36",
                    ],
                },
                prerequisite_main_version: Some("3.6"),
                post_update_calibration: None,
            },
        ],
        usb_evidence: &CONTROLLER_MAIN_BT_AND_RUNTIME_EVIDENCE,
        notes: Some(
            "Shares model code NS08 with Original KingKong; confirm generation before updating.",
        ),
    },
    CatalogEntry {
        id: "kingkong-2-pro",
        archive_slug: "kingkong2-pro",
        display_name: "GuliKit KingKong 2 Pro (NS09)",
        model_code: Some("NS09"),
        family: "kingkong-2",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[
            ComponentSpec {
                component: ComponentKind::Main,
                entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press A.",
                expected_volume_label: Some("GuliKit"),
                update_notes: "Copy only NS09_V5.1.bin to the GuliKit drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
                version_readback: VersionReadbackSource::OptionalDriveFile,
                post_flash: PostFlashBehavior::AutoDisconnectOnly,
                filename_rule: FilenameRule {
                    required_any: &["ns09"],
                    required_component_any: &[],
                    forbidden_any: &["ns08", "ns09t", "bt", "bluetooth"],
                },
                prerequisite_main_version: None,
                post_update_calibration: Some(CALIBRATION_KK2_VIBRATE),
            },
            ComponentSpec {
                component: ComponentKind::Bluetooth,
                entry_instructions: "Power off, connect USB, and press Set (gear) + A together.",
                expected_volume_label: None,
                update_notes: "Requires Main V3.6 or higher before applying Bluetooth 1.19.",
                transport: UpdateTransport::VendorScsiBot,
                bt_signature: Some(crate::version::BT_SIGNATURE),
                volume_rule: None,
                version_readback: VersionReadbackSource::VendorScsiF1,
                post_flash: PostFlashBehavior::PowerCycleAndReenter,
                filename_rule: FilenameRule {
                    required_any: &["ns09", "kingkong2", "kingkong 2"],
                    required_component_any: &["bt", "bluetooth", "kingkong2", "kingkong 2"],
                    forbidden_any: &[
                        "ns09t", "ns39", "ns38", "ns37", "ns59", "ns68", "ns69", "pc05", "dg3",
                        "ns35", "ns36",
                    ],
                },
                prerequisite_main_version: Some("3.6"),
                post_update_calibration: None,
            },
        ],
        usb_evidence: &CONTROLLER_MAIN_BT_AND_RUNTIME_EVIDENCE,
        notes: Some("Shares model code NS09 with Zen Pro and Original KingKong Pro."),
    },
    CatalogEntry {
        id: "zen-pro",
        archive_slug: "zen-pro",
        display_name: "GuliKit Zen Pro (NS09)",
        model_code: Some("NS09"),
        family: "kingkong-2",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[
            ComponentSpec {
                component: ComponentKind::Main,
                entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press A.",
                expected_volume_label: Some("GuliKit"),
                update_notes: "Copy only NS09_V5.1.bin to the GuliKit drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
                version_readback: VersionReadbackSource::OptionalDriveFile,
                post_flash: PostFlashBehavior::AutoDisconnectOnly,
                filename_rule: FilenameRule {
                    required_any: &["ns09"],
                    required_component_any: &[],
                    forbidden_any: &["ns08", "ns09t", "bt", "bluetooth"],
                },
                prerequisite_main_version: None,
                post_update_calibration: Some(CALIBRATION_KK2_VIBRATE),
            },
            ComponentSpec {
                component: ComponentKind::Bluetooth,
                entry_instructions: "Power off, connect USB, and press Set (gear) + A together.",
                expected_volume_label: None,
                update_notes: "Requires Main V3.6 or higher before applying Bluetooth 1.19.",
                transport: UpdateTransport::VendorScsiBot,
                bt_signature: Some(crate::version::BT_SIGNATURE),
                volume_rule: None,
                version_readback: VersionReadbackSource::VendorScsiF1,
                post_flash: PostFlashBehavior::PowerCycleAndReenter,
                filename_rule: FilenameRule {
                    required_any: &["ns09", "kingkong2", "kingkong 2"],
                    required_component_any: &["bt", "bluetooth", "kingkong2", "kingkong 2"],
                    forbidden_any: &[
                        "ns09t", "ns39", "ns38", "ns37", "ns59", "ns68", "ns69", "pc05", "dg3",
                        "ns35", "ns36",
                    ],
                },
                prerequisite_main_version: Some("3.6"),
                post_update_calibration: None,
            },
        ],
        usb_evidence: &CONTROLLER_MAIN_BT_AND_RUNTIME_EVIDENCE,
        notes: Some("Shares model code NS09 with KingKong 2 Pro and Original KingKong Pro."),
    },
    CatalogEntry {
        id: "kingkong-original",
        archive_slug: "kingkong",
        display_name: "GuliKit Original KingKong (NS08)",
        model_code: Some("NS08"),
        family: "kingkong-original",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Main,
            entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press A.",
            expected_volume_label: Some("GuliKit"),
            update_notes: "Copy only NS08_V5.1.bin on eligible later hardware; excluded from KingKong 2 Bluetooth updates.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
            version_readback: VersionReadbackSource::OptionalDriveFile,
            post_flash: PostFlashBehavior::AutoDisconnectOnly,
            filename_rule: FilenameRule {
                required_any: &["ns08"],
                required_component_any: &[],
                forbidden_any: &["ns09", "ns09t", "bt", "bluetooth"],
            },
            prerequisite_main_version: None,
            post_update_calibration: Some(CALIBRATION_KK2_VIBRATE),
        }],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: Some(
            "Early hardware without the rear hole is excluded from V5.1; shares NS08 with KingKong 2.",
        ),
    },
    CatalogEntry {
        id: "kingkong-pro-original",
        archive_slug: "kingkong-pro",
        display_name: "GuliKit Original KingKong Pro (NS09)",
        model_code: Some("NS09"),
        family: "kingkong-original",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Main,
            entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press A.",
            expected_volume_label: Some("GuliKit"),
            update_notes: "Copy only NS09_V5.1.bin on eligible later hardware; excluded from KingKong 2 Bluetooth updates.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
            version_readback: VersionReadbackSource::OptionalDriveFile,
            post_flash: PostFlashBehavior::AutoDisconnectOnly,
            filename_rule: FilenameRule {
                required_any: &["ns09"],
                required_component_any: &[],
                forbidden_any: &["ns08", "ns09t", "bt", "bluetooth"],
            },
            prerequisite_main_version: None,
            post_update_calibration: Some(CALIBRATION_KK2_VIBRATE),
        }],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: Some("Early hardware without the rear hole is excluded from V5.1; shares NS09."),
    },
    CatalogEntry {
        id: "ns68",
        archive_slug: "tt-pro",
        display_name: "GuliKit TT Pro (NS68)",
        model_code: Some("NS68"),
        family: "tt",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[
            ComponentSpec {
                component: ComponentKind::Main,
                entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press Home.",
                expected_volume_label: Some("GuliKit"),
                update_notes: "Copy NS68_TT-PRO_V7.9.bin to the GuliKit drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
                version_readback: VersionReadbackSource::OptionalDriveFile,
                post_flash: PostFlashBehavior::NormalBootBeforeVerify,
                filename_rule: FilenameRule {
                    required_any: &["ns68"],
                    required_component_any: &[],
                    forbidden_any: &["ns69", "bt", "bluetooth"],
                },
                prerequisite_main_version: None,
                post_update_calibration: Some(CALIBRATION_NEW_A),
            },
            ComponentSpec {
                component: ComponentKind::Bluetooth,
                entry_instructions: "Power off, connect USB, then hold Settings (gear) and press Home.",
                expected_volume_label: Some("GuliKit BT"),
                update_notes: "Copy NS69_NS68_BT_V05.bin to the GuliKit BT drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit BT")),
                version_readback: VersionReadbackSource::NoneOnVolume,
                post_flash: PostFlashBehavior::AutoDisconnectOnly,
                filename_rule: FilenameRule {
                    required_any: &["ns68", "ns69", "tt"],
                    required_component_any: &["bt", "bluetooth"],
                    forbidden_any: &[
                        "ns39", "ns38", "ns37", "ns08", "ns09", "ns09t", "ns59", "pc05", "dg3",
                        "ns35", "ns36",
                    ],
                },
                prerequisite_main_version: None,
                post_update_calibration: None,
            },
        ],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: Some("Bundled Hyperlink 2 (PC05) receiver updates separately."),
    },
    CatalogEntry {
        id: "ns69",
        archive_slug: "tt-max",
        display_name: "GuliKit TT Max (NS69)",
        model_code: Some("NS69"),
        family: "tt",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[
            ComponentSpec {
                component: ComponentKind::Main,
                entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press Home.",
                expected_volume_label: Some("GuliKit"),
                update_notes: "Copy NS69_TT-MAX_V7.9.bin to the GuliKit drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
                version_readback: VersionReadbackSource::OptionalDriveFile,
                post_flash: PostFlashBehavior::NormalBootBeforeVerify,
                filename_rule: FilenameRule {
                    required_any: &["ns69"],
                    required_component_any: &[],
                    forbidden_any: &["ns68", "bt", "bluetooth"],
                },
                prerequisite_main_version: None,
                post_update_calibration: Some(CALIBRATION_NEW_A),
            },
            ComponentSpec {
                component: ComponentKind::Bluetooth,
                entry_instructions: "Power off, connect USB, then hold Settings (gear) and press Home.",
                expected_volume_label: Some("GuliKit BT"),
                update_notes: "Copy NS69_NS68_BT_V05.bin to the GuliKit BT drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit BT")),
                version_readback: VersionReadbackSource::NoneOnVolume,
                post_flash: PostFlashBehavior::AutoDisconnectOnly,
                filename_rule: FilenameRule {
                    required_any: &["ns68", "ns69", "tt"],
                    required_component_any: &["bt", "bluetooth"],
                    forbidden_any: &[
                        "ns39", "ns38", "ns37", "ns08", "ns09", "ns09t", "ns59", "pc05", "dg3",
                        "ns35", "ns36",
                    ],
                },
                prerequisite_main_version: None,
                post_update_calibration: None,
            },
        ],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: Some("Bundled Hyperlink 2 (PC05) receiver updates separately."),
    },
    CatalogEntry {
        id: "es",
        archive_slug: "es",
        display_name: "GuliKit ES",
        model_code: None,
        family: "es",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Main,
            entry_instructions: "Power off, connect USB, then hold Settings (gear) and press Home.",
            expected_volume_label: Some("GuliKit"),
            update_notes: "Copy only ES_V4.6.bin to the GuliKit drive root.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Prefix("GuliKit")),
            version_readback: VersionReadbackSource::GuliTxtOrVolumeLabel,
            post_flash: PostFlashBehavior::NormalBootBeforeVerify,
            filename_rule: FilenameRule {
                required_any: &["es"],
                required_component_any: &[],
                forbidden_any: &["es pro", "es max", "ns39", "ns38", "ns35", "pc05"],
            },
            prerequisite_main_version: None,
            post_update_calibration: Some(CALIBRATION_ES),
        }],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: Some("Hall-effect joystick model; shares shell appearance with ES Pro."),
    },
    CatalogEntry {
        id: "es-pro",
        archive_slug: "es-pro",
        display_name: "GuliKit ES Pro",
        model_code: None,
        family: "es",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Main,
            entry_instructions: "Power off, connect USB, then hold Settings (gear) and press Home.",
            expected_volume_label: Some("GuliKit"),
            update_notes: "Copy only ES_PRO_V4.6.bin to the GuliKit drive root.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Prefix("GuliKit")),
            version_readback: VersionReadbackSource::GuliTxtOrVolumeLabel,
            post_flash: PostFlashBehavior::NormalBootBeforeVerify,
            filename_rule: FilenameRule {
                required_any: &["es pro"],
                required_component_any: &[],
                forbidden_any: &["es max", "ns39", "ns38", "ns35", "pc05"],
            },
            prerequisite_main_version: None,
            post_update_calibration: Some(CALIBRATION_ES),
        }],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: Some("TMR joystick model; shares shell appearance with ES."),
    },
    CatalogEntry {
        id: "es-max",
        archive_slug: "es-max",
        display_name: "GuliKit ES Max",
        model_code: None,
        family: "es",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Main,
            entry_instructions: "Power off, connect USB, then hold Settings (gear) and press Home.",
            expected_volume_label: Some("GuliKit"),
            update_notes: "Copy only ES_MAX_V4.6.bin to the GuliKit drive root.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Prefix("GuliKit")),
            version_readback: VersionReadbackSource::GuliTxtOrVolumeLabel,
            post_flash: PostFlashBehavior::NormalBootBeforeVerify,
            filename_rule: FilenameRule {
                required_any: &["es max"],
                required_component_any: &[],
                forbidden_any: &["es pro", "ns39", "ns38", "ns35", "pc05"],
            },
            prerequisite_main_version: None,
            post_update_calibration: Some(CALIBRATION_ES),
        }],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: Some("Includes a separate Hyperlink 2 (PC05) receiver that updates independently."),
    },
    CatalogEntry {
        id: "ns18",
        archive_slug: "elves",
        display_name: "GuliKit Elves (NS18)",
        model_code: Some("NS18"),
        family: "elves",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Main,
            entry_instructions: "Power off, connect USB, then hold APG and press A.",
            expected_volume_label: Some("GuliKit"),
            update_notes: "Copy only the NS18 V1.3 binary from GuliKit_NS18_NS19_V1.3.zip.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
            version_readback: VersionReadbackSource::OptionalDriveFile,
            post_flash: PostFlashBehavior::AutoDisconnectOnly,
            filename_rule: FilenameRule {
                required_any: &["ns18"],
                required_component_any: &[],
                forbidden_any: &["ns19", "ns58", "ns59"],
            },
            prerequisite_main_version: None,
            post_update_calibration: Some(CALIBRATION_KK2_VIBRATE),
        }],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: None,
    },
    CatalogEntry {
        id: "ns19",
        archive_slug: "elves-pro",
        display_name: "GuliKit Elves Pro (NS19)",
        model_code: Some("NS19"),
        family: "elves",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Main,
            entry_instructions: "Power off, connect USB, then hold APG and press A.",
            expected_volume_label: Some("GuliKit"),
            update_notes: "Copy only the NS19 V1.3 binary from GuliKit_NS18_NS19_V1.3.zip.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
            version_readback: VersionReadbackSource::OptionalDriveFile,
            post_flash: PostFlashBehavior::AutoDisconnectOnly,
            filename_rule: FilenameRule {
                required_any: &["ns19"],
                required_component_any: &[],
                forbidden_any: &["ns18", "ns58", "ns59"],
            },
            prerequisite_main_version: None,
            post_update_calibration: Some(CALIBRATION_KK2_VIBRATE),
        }],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: None,
    },
    CatalogEntry {
        id: "ns58",
        archive_slug: "elves-2",
        display_name: "GuliKit Elves 2 (NS58)",
        model_code: Some("NS58"),
        family: "elves-2",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Main,
            entry_instructions: "Power off, connect USB, then hold Settings (gear) and press Home.",
            expected_volume_label: Some("GuliKit"),
            update_notes: "Copy only NS58_Elves2_V3.7.bin to the GuliKit drive root.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Prefix("GuliKit")),
            version_readback: VersionReadbackSource::GuliTxtOrVolumeLabel,
            post_flash: PostFlashBehavior::NormalBootBeforeVerify,
            filename_rule: FilenameRule {
                required_any: &["ns58", "elves 2", "elves2"],
                required_component_any: &[],
                forbidden_any: &["ns59", "elves 2 pro", "elves2 pro", "bt", "bluetooth"],
            },
            prerequisite_main_version: None,
            post_update_calibration: Some(CALIBRATION_NEW_A),
        }],
        usb_evidence: &CONTROLLER_MAIN_AND_RUNTIME_EVIDENCE,
        notes: Some("Uses Settings + Home for Main update mode, unlike Elves 2 Pro (NS59)."),
    },
    CatalogEntry {
        id: "ns59",
        archive_slug: "elves-2-pro",
        display_name: "GuliKit Elves 2 Pro (NS59)",
        model_code: Some("NS59"),
        family: "elves-2",
        category: ProductCategory::Controller,
        flash_support: FlashSupport::Unsupported,
        components: &[
            ComponentSpec {
                component: ComponentKind::Main,
                entry_instructions: "Power off, connect USB, then hold APG (overlapping squares) and press A.",
                expected_volume_label: Some("GuliKit"),
                update_notes: "Copy only the NS59 V5.8 binary to the GuliKit drive root.",
                transport: UpdateTransport::MassStorageVolume,
                bt_signature: None,
                volume_rule: Some(VolumeMatchRule::Exact("GuliKit")),
                version_readback: VersionReadbackSource::OptionalDriveFile,
                post_flash: PostFlashBehavior::NormalBootBeforeVerify,
                filename_rule: FilenameRule {
                    required_any: &["ns59", "elves 2 pro", "elves2 pro"],
                    required_component_any: &[],
                    forbidden_any: &["ns58", "bt", "bluetooth"],
                },
                prerequisite_main_version: None,
                post_update_calibration: Some(CALIBRATION_NEW_A),
            },
            ComponentSpec {
                component: ComponentKind::Bluetooth,
                entry_instructions: "Power off, connect USB, then hold Settings (gear) and press A.",
                expected_volume_label: None,
                update_notes: "Shares the Windows Bluetooth 5.07 updater with NS38 and NS39.",
                transport: UpdateTransport::VendorScsiBot,
                bt_signature: Some(crate::version::BT_SIGNATURE),
                volume_rule: None,
                version_readback: VersionReadbackSource::VendorScsiF1,
                post_flash: PostFlashBehavior::PowerCycleAndReenter,
                filename_rule: FilenameRule {
                    required_any: &["ns59", "elves 2 pro", "elves2 pro"],
                    required_component_any: &["bt", "bluetooth"],
                    forbidden_any: &[
                        "ns37", "ns08", "ns09", "ns09t", "ns68", "ns69", "pc05", "dg3", "ns35",
                        "ns36",
                    ],
                },
                prerequisite_main_version: None,
                post_update_calibration: None,
            },
        ],
        usb_evidence: &CONTROLLER_MAIN_BT_AND_RUNTIME_EVIDENCE,
        notes: None,
    },
    CatalogEntry {
        id: "ns36",
        archive_slug: "goku-2",
        display_name: "GuliKit Goku 2 (NS36)",
        model_code: Some("NS36"),
        family: "adapter",
        category: ProductCategory::Adapter,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Other(Cow::Borrowed("adapter")),
            entry_instructions: "Hold the adapter side button while plugging it into a computer USB port.",
            expected_volume_label: Some("GuliKit *"),
            update_notes: "Copy NS36_V3.4.bin to the removable drive root.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Prefix("GuliKit")),
            version_readback: VersionReadbackSource::GuliTxtOrVolumeLabel,
            post_flash: PostFlashBehavior::AutoDisconnectOnly,
            filename_rule: FilenameRule {
                required_any: &["ns36", "goku 2", "goku2"],
                required_component_any: &[],
                forbidden_any: &["ns35", "ns38", "ns39", "pc05"],
            },
            prerequisite_main_version: None,
            post_update_calibration: None,
        }],
        usb_evidence: &[],
        notes: Some("Vendor docs specify a 'GuliKit *' drive without a published USB VID:PID."),
    },
    CatalogEntry {
        id: "pc05",
        archive_slug: "hyperlink-2-pc05",
        display_name: "GuliKit Hyperlink 2 (PC05)",
        model_code: Some("PC05"),
        family: "adapter",
        category: ProductCategory::Adapter,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Other(Cow::Borrowed("receiver")),
            entry_instructions: "Hold the receiver side button while inserting it into a computer USB port.",
            expected_volume_label: Some("GuliKitPC05"),
            update_notes: "Copy PC05_V2.0.bin to the GuliKitPC05 drive root.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Exact("GuliKitPC05")),
            version_readback: VersionReadbackSource::NoneOnVolume,
            post_flash: PostFlashBehavior::AutoDisconnectOnly,
            filename_rule: FilenameRule {
                required_any: &["pc05", "hyperlink 2", "hyperlink2"],
                required_component_any: &[],
                forbidden_any: &["dg3", "kk3", "ns35", "ns36", "ns38", "ns39"],
            },
            prerequisite_main_version: None,
            post_update_calibration: None,
        }],
        usb_evidence: &[],
        notes: Some(
            "Also bundled with ES Max, TT Pro, and TT Max; volume GuliKitPC05 distinguishes it from KK3 Hyperlink.",
        ),
    },
    CatalogEntry {
        id: "kk3-hyperlink-adapter",
        archive_slug: "kk3-hyperlink-adapter",
        display_name: "GuliKit KK3 Hyperlink Adapter",
        model_code: None,
        family: "adapter",
        category: ProductCategory::Adapter,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Other(Cow::Borrowed("adapter")),
            entry_instructions: "Hold the adapter side button while inserting it into a computer USB port.",
            expected_volume_label: Some("Gulikit Dg3"),
            update_notes: "Copy KK3_Hyperlink_Adapter_V1.1.bin to the Gulikit Dg3 drive root.",
            transport: UpdateTransport::MassStorageVolume,
            bt_signature: None,
            volume_rule: Some(VolumeMatchRule::Exact("Gulikit Dg3")),
            version_readback: VersionReadbackSource::NoneOnVolume,
            post_flash: PostFlashBehavior::AutoDisconnectOnly,
            filename_rule: FilenameRule {
                required_any: &["hyperlink adapter", "kk3 hyperlink", "dg3"],
                required_component_any: &[],
                forbidden_any: &["pc05", "hyperlink 2", "ns35", "ns36", "ns38", "ns39"],
            },
            prerequisite_main_version: None,
            post_update_calibration: None,
        }],
        usb_evidence: &[],
        notes: Some("Original KK3 Max receiver; volume Gulikit Dg3 distinguishes it from PC05."),
    },
    CatalogEntry {
        id: "ns35",
        archive_slug: "switch-2-dock-ns35",
        display_name: "GuliKit Switch 2 Dock (NS35)",
        model_code: Some("NS35"),
        family: "dock",
        category: ProductCategory::Dock,
        flash_support: FlashSupport::Unsupported,
        components: &[ComponentSpec {
            component: ComponentKind::Other(Cow::Borrowed("dock")),
            entry_instructions: "Connect a USB data cable from the computer to the rear AC ADAPTER USB-C port.",
            expected_volume_label: None,
            update_notes: "Uses the vendor dock updater (NS35_V00.00.7E.10.bin via EP0 control transfers), not a mass-storage copy.",
            transport: UpdateTransport::VendorUsbControl,
            bt_signature: None,
            volume_rule: None,
            version_readback: VersionReadbackSource::Unavailable,
            post_flash: PostFlashBehavior::VendorControlOnly,
            filename_rule: FilenameRule {
                required_any: &["ns35"],
                required_component_any: &[],
                forbidden_any: &["ns36", "ns37", "ns38", "ns39", "pc05"],
            },
            prerequisite_main_version: None,
            post_update_calibration: None,
        }],
        usb_evidence: &NS35_USB_EVIDENCE,
        notes: Some("Do not hold DOCK MODE or copy dock firmware to a controller update volume."),
    },
];
