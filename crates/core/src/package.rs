//! Offline inspection of reviewed official firmware packages.

use object::read::pe::PeFile32;
use serde::{Deserialize, Serialize, de};
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};
use std::{fmt, str::FromStr};

/// Upper bound checked before reading a package from an untrusted file.
pub const MAX_ARCHIVE_SIZE: usize = 64 * 1024 * 1024;
const MAX_ARCHIVE_MEMBER_SIZE: usize = 4 * 1024 * 1024;
const MAX_BLUETOOTH_PAYLOAD_SIZE: usize = 1024 * 1024;
const LOCAL_SOURCE_URL: &str = "local://untested";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Component {
    Main,
    Bluetooth,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Model {
    Kk3Max,
}

/// Fixed byte format understood by the package inspector.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveParserKind {
    /// A bounded raw NS39 Main firmware BIN; the selected member is the payload.
    MainBinV1,
    /// The reviewed KK3 Bluetooth PE32 layout with embedded signature/version/length.
    BluetoothPeV1,
    /// A bounded raw firmware BIN for any catalog product; the selected member is the payload.
    RawBinV1,
    /// A Bluetooth PE32 updater whose member SHA-256 is pinned while the embedded `FOT\0` payload length is read from the PE header.
    BluetoothPeAutoV1,
}

/// Descriptive snapshot supplied by the pinned archive-record loader.
///
/// Construct this from the exact record resolved at `archive_revision` and `path`.
/// Core validates its format and byte claims, but does not establish Git membership
/// or vendor authenticity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveSelectionData {
    pub archive_revision: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<String>,
    pub component: Component,
    pub version: String,
    pub archive: String,
    pub archive_size: u64,
    pub archive_sha256: String,
    pub firmware_member: String,
    pub member_size: u64,
    pub member_sha256: String,
    pub payload_size: u64,
    pub payload_sha256: String,
    pub source_url: String,
    pub parser: ArchiveParserKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bt_signature: Option<[u8; 16]>,
}

/// Structurally validated snapshot of one selected archive record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ArchiveSelection {
    data: Box<ArchiveSelectionData>,
}

impl ArchiveSelection {
    /// The checked, immutable record snapshot.
    #[must_use]
    pub fn data(&self) -> &ArchiveSelectionData {
        &self.data
    }
}

impl<'de> Deserialize<'de> for ArchiveSelection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let data = ArchiveSelectionData::deserialize(deserializer)?;
        Self::try_from(data).map_err(de::Error::custom)
    }
}

impl TryFrom<ArchiveSelectionData> for ArchiveSelection {
    type Error = PackageError;

    fn try_from(data: ArchiveSelectionData) -> Result<Self, Self::Error> {
        validate_archive_selection(&data)?;
        Ok(Self {
            data: Box::new(data),
        })
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unsupported {kind}: {value}")]
pub struct SelectionError {
    kind: &'static str,
    value: String,
}

impl FromStr for Model {
    type Err = SelectionError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "kk3-max" => Ok(Self::Kk3Max),
            _ => Err(SelectionError {
                kind: "model",
                value: value.into(),
            }),
        }
    }
}

impl FromStr for Component {
    type Err = SelectionError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "main" => Ok(Self::Main),
            "bluetooth" => Ok(Self::Bluetooth),
            _ => Err(SelectionError {
                kind: "component",
                value: value.into(),
            }),
        }
    }
}

impl fmt::Display for Model {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kk3Max => f.write_str("kk3-max"),
        }
    }
}

impl fmt::Display for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Main => "main",
            Self::Bluetooth => "bluetooth",
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PackageError {
    #[error("{kind} size mismatch: expected {expected}, received {actual}")]
    Size {
        kind: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("{kind} SHA-256 does not match the reviewed release")]
    Digest { kind: &'static str },
    #[error("invalid ZIP package: {0}")]
    Archive(#[from] zip::result::ZipError),
    #[error("cannot read firmware member: {0}")]
    Read(#[from] std::io::Error),
    #[error("firmware member is not a regular, unencrypted file")]
    InvalidMember,
    #[error("invalid PE executable: {0}")]
    Executable(#[from] object::Error),
    #[error("embedded firmware address or length is outside the executable")]
    EmbeddedRange,
    #[error("embedded firmware metadata does not match the reviewed release")]
    EmbeddedMetadata,
    #[error("archive selection is unsupported or malformed: {0}")]
    InvalidArchiveSelection(&'static str),
    #[error("{0}")]
    LocalPackage(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInfo {
    pub model: Model,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<String>,
    pub component: Component,
    pub version: String,
    pub payload_size: usize,
    pub payload_sha256: String,
    pub archive_sha256: String,
    pub source_url: String,
    pub member: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_selection: Option<ArchiveSelection>,
}

impl PackageInfo {
    /// Apply version-direction policy using this package's selected target.
    ///
    /// # Errors
    /// Rejects malformed component-specific version text.
    pub fn decision_for_installed(
        &self,
        installed: &str,
        policy: crate::version::VersionPolicy,
    ) -> Result<crate::version::VersionDecision, crate::version::UnknownVersion> {
        crate::version::release_decision(self.component, installed, &self.version, policy)
    }

    /// Check that display/receipt metadata still describes this selected record.
    #[must_use]
    pub fn matches_archive_selection(&self, selection: &ArchiveSelection) -> bool {
        let data = selection.data();
        let payload_matches = if data.parser == ArchiveParserKind::BluetoothPeAutoV1 {
            self.payload_size > 0
                && self.payload_size <= MAX_BLUETOOTH_PAYLOAD_SIZE
                && self.payload_size.is_multiple_of(512)
                && valid_sha256(&self.payload_sha256)
        } else {
            self.payload_size == usize::try_from(data.payload_size).unwrap_or(usize::MAX)
                && self.payload_sha256 == data.payload_sha256
        };
        self.model == Model::Kk3Max
            && self.product_id == data.product_id
            && self.component == data.component
            && self.version == data.version
            && payload_matches
            && self.archive_sha256 == data.archive_sha256
            && self.source_url == data.source_url
            && self.member == data.firmware_member
            && self.archive_selection.as_ref() == Some(selection)
    }
}

#[derive(Debug)]
pub struct VerifiedPackage {
    info: PackageInfo,
    payload: Vec<u8>,
    bluetooth_version: Option<u16>,
    bt_signature: Option<[u8; 16]>,
}

impl VerifiedPackage {
    /// Authenticate an original reviewed archive and extract its selected payload offline.
    ///
    /// # Errors
    ///
    /// Rejects unreviewed archive lengths/digests, invalid or encrypted ZIP members,
    /// read failures, mismatched member/payload digests and incompatible embedded
    /// executable metadata or address ranges. No embedded executable is run.
    pub fn inspect(bytes: &[u8], model: Model, component: Component) -> Result<Self, PackageError> {
        let release = release_from_archive(bytes, model, component)?;
        let member = read_member(bytes, release.member, release.member_size)?;
        verify_bytes(
            &member,
            release.member_size,
            release.member_sha256,
            "member",
        )?;
        let payload = match component {
            Component::Main => member,
            Component::Bluetooth => extract_bluetooth_payload(&member, release)?,
        };
        verify_bytes(
            &payload,
            release.payload_size,
            release.payload_sha256,
            "payload",
        )?;
        Ok(Self {
            info: PackageInfo {
                model,
                product_id: None,
                component,
                version: release.version.into(),
                payload_size: payload.len(),
                payload_sha256: release.payload_sha256.into(),
                archive_sha256: release.archive_sha256.into(),
                source_url: release.source_url.into(),
                member: release.member.into(),
                archive_selection: None,
            },
            payload,
            bluetooth_version: release.bluetooth_version,
            bt_signature: (component == Component::Bluetooth)
                .then_some(crate::version::BT_SIGNATURE),
        })
    }

    /// Inspect an archive using a structurally validated format selection.
    ///
    /// The caller must obtain the selection from the exact archive record resolved
    /// at its immutable revision. This verifies the selected archive/member/payload
    /// bytes and parser identity; it does not establish repository membership.
    ///
    /// # Errors
    /// Rejects mismatched archive/member/payload size or digest, unsupported PE
    /// metadata, structurally invalid firmware images, and malformed selected package contents.
    pub fn inspect_selected(
        bytes: &[u8],
        selection: &ArchiveSelection,
    ) -> Result<Self, PackageError> {
        let data = selection.data();
        let archive_size = usize::try_from(data.archive_size)
            .map_err(|_| PackageError::InvalidArchiveSelection("archive_size"))?;
        verify_bytes(bytes, archive_size, &data.archive_sha256, "archive")?;
        let member_size = usize::try_from(data.member_size)
            .map_err(|_| PackageError::InvalidArchiveSelection("member_size"))?;
        let member = read_member(bytes, &data.firmware_member, member_size)?;
        verify_bytes(&member, member_size, &data.member_sha256, "member")?;
        let (payload, bluetooth_version, bt_signature) = match data.parser {
            ArchiveParserKind::MainBinV1 => (member, None, None),
            ArchiveParserKind::RawBinV1 => {
                if let Some(product_id) = data.product_id.as_deref() {
                    validate_binary_structure(product_id, data.component, &member)?;
                }
                (member, None, None)
            }
            ArchiveParserKind::BluetoothPeV1 => {
                let expected_payload_size = usize::try_from(data.payload_size)
                    .map_err(|_| PackageError::InvalidArchiveSelection("payload_size"))?;
                let version = parse_bluetooth_version(&data.version)?;
                let sig = data.bt_signature.unwrap_or(crate::version::BT_SIGNATURE);
                let payload =
                    extract_bluetooth_payload_for(&member, version, expected_payload_size, &sig)?;
                (payload, Some(version), Some(sig))
            }
            ArchiveParserKind::BluetoothPeAutoV1 => {
                let expected_version = parse_bluetooth_version(&data.version)?;
                let sig = data
                    .bt_signature
                    .ok_or(PackageError::InvalidArchiveSelection("bt_signature"))?;
                let (payload, version) =
                    extract_bluetooth_payload_auto(&member, Some(expected_version), &sig, true)?;
                (payload, Some(version), Some(sig))
            }
        };
        let (payload_size, payload_sha256) = if data.parser == ArchiveParserKind::BluetoothPeAutoV1
        {
            (payload.len(), hex::encode(Sha256::digest(&payload)))
        } else {
            let expected_size = usize::try_from(data.payload_size)
                .map_err(|_| PackageError::InvalidArchiveSelection("payload_size"))?;
            verify_bytes(&payload, expected_size, &data.payload_sha256, "payload")?;
            (payload.len(), data.payload_sha256.clone())
        };
        Ok(Self {
            info: PackageInfo {
                model: Model::Kk3Max,
                product_id: data.product_id.clone(),
                component: data.component,
                version: data.version.clone(),
                payload_size,
                payload_sha256,
                archive_sha256: data.archive_sha256.clone(),
                source_url: data.source_url.clone(),
                member: data.firmware_member.clone(),
                archive_selection: Some(selection.clone()),
            },
            payload,
            bluetooth_version,
            bt_signature,
        })
    }

    /// Inspect a local `.zip` or raw `.bin` package for any catalog product (untested).
    ///
    /// Performs bounded, offline extraction and SHA-256 measurement without executing
    /// embedded Windows executables. Ignores `__MACOSX/` and `._*` `AppleDouble` entries
    /// and disambiguates multi-BIN ZIP archives using `model_code` or `product_id`.
    ///
    /// # Errors
    /// Rejects empty, oversized, encrypted, non-regular, ambiguous, or opaque `.exe`-only inputs.
    pub fn inspect_untested_local(
        bytes: &[u8],
        filename: &str,
        product_id: &str,
        model_code: Option<&str>,
        component: Component,
    ) -> Result<Self, PackageError> {
        if bytes.is_empty() {
            return Err(PackageError::LocalPackage("firmware file is empty".into()));
        }
        if bytes.len() > MAX_ARCHIVE_SIZE {
            return Err(PackageError::Size {
                kind: "archive",
                expected: MAX_ARCHIVE_SIZE,
                actual: bytes.len(),
            });
        }
        let base_filename = file_basename(filename);
        if has_extension(base_filename, "bin") {
            return Self::inspect_untested_local_bin(bytes, base_filename, product_id, component);
        }
        if has_extension(base_filename, "exe") {
            let spec = catalog_component_spec(product_id, component);
            if component == Component::Bluetooth
                && let Some(sig) = spec.and_then(|s| s.bt_signature)
                && bytes.len() <= MAX_ARCHIVE_MEMBER_SIZE
            {
                if let Some(spec) = spec {
                    spec.check_firmware_filename(base_filename)
                        .map_err(PackageError::LocalPackage)?;
                }
                if let Ok((payload, bt_ver)) =
                    extract_bluetooth_payload_auto(bytes, None, &sig, false)
                {
                    let version = format!("{}.{:02}", bt_ver / 100, bt_ver % 100);
                    return Ok(Self {
                        info: PackageInfo {
                            model: Model::Kk3Max,
                            product_id: Some(product_id.to_owned()),
                            component,
                            version,
                            payload_size: payload.len(),
                            payload_sha256: hex::encode(Sha256::digest(&payload)),
                            archive_sha256: hex::encode(Sha256::digest(bytes)),
                            source_url: LOCAL_SOURCE_URL.into(),
                            member: base_filename.to_owned(),
                            archive_selection: None,
                        },
                        payload,
                        bluetooth_version: Some(bt_ver),
                        bt_signature: Some(sig),
                    });
                }
            }
            return Err(PackageError::LocalPackage(
                "opaque Windows .exe updater cannot be extracted automatically; please supply a .bin or .zip firmware package".into(),
            ));
        }
        if !has_extension(base_filename, "zip") {
            return Err(PackageError::LocalPackage(
                "unsupported local firmware file; please supply a .bin or .zip package".into(),
            ));
        }
        Self::inspect_untested_local_zip(bytes, base_filename, product_id, model_code, component)
    }

    fn inspect_untested_local_bin(
        bytes: &[u8],
        base_filename: &str,
        product_id: &str,
        component: Component,
    ) -> Result<Self, PackageError> {
        if bytes.len() > MAX_ARCHIVE_MEMBER_SIZE {
            return Err(PackageError::Size {
                kind: "member",
                expected: MAX_ARCHIVE_MEMBER_SIZE,
                actual: bytes.len(),
            });
        }
        if let Some(spec) = catalog_component_spec(product_id, component) {
            spec.check_firmware_filename(base_filename)
                .map_err(PackageError::LocalPackage)?;
        }
        validate_binary_structure(product_id, component, bytes)?;
        let digest = hex::encode(Sha256::digest(bytes));
        let version = parse_version_from_filename(base_filename).unwrap_or_else(|| "local".into());
        Ok(Self {
            info: PackageInfo {
                model: Model::Kk3Max,
                product_id: Some(product_id.to_owned()),
                component,
                version,
                payload_size: bytes.len(),
                payload_sha256: digest.clone(),
                archive_sha256: digest,
                source_url: LOCAL_SOURCE_URL.into(),
                member: base_filename.to_owned(),
                archive_selection: None,
            },
            payload: bytes.to_vec(),
            bluetooth_version: None,
            bt_signature: None,
        })
    }

    fn inspect_untested_local_zip(
        bytes: &[u8],
        base_filename: &str,
        product_id: &str,
        model_code: Option<&str>,
        component: Component,
    ) -> Result<Self, PackageError> {
        let spec = catalog_component_spec(product_id, component);
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
        let mut bin_entries = Vec::new();
        let mut exe_entries = Vec::new();
        for index in 0..archive.len() {
            let entry = archive.by_index(index)?;
            let name = entry.name()?.into_owned();
            if is_ignored_zip_entry(&name) || entry.is_dir() {
                continue;
            }
            if !entry.is_file() || entry.encrypted() || !is_regular_unix_mode(entry.unix_mode()) {
                return Err(PackageError::InvalidMember);
            }
            if has_extension(&name, "bin") {
                bin_entries.push((index, name));
            } else if has_extension(&name, "exe") {
                exe_entries.push((index, name));
            }
        }

        if bin_entries.is_empty() {
            if !exe_entries.is_empty() {
                if component == Component::Bluetooth && exe_entries.len() == 1 {
                    let expected_sig = spec
                        .and_then(|s| s.bt_signature)
                        .unwrap_or(crate::version::BT_SIGNATURE);
                    if let Some((payload, bt_ver, version)) =
                        try_extract_local_bt_pe(&mut archive, exe_entries[0].0, &expected_sig)?
                    {
                        if let Some(spec) = spec {
                            spec.check_firmware_filename(&exe_entries[0].1)
                                .map_err(PackageError::LocalPackage)?;
                        }
                        return Ok(Self {
                            info: PackageInfo {
                                model: Model::Kk3Max,
                                product_id: Some(product_id.to_owned()),
                                component,
                                version,
                                payload_size: payload.len(),
                                payload_sha256: hex::encode(Sha256::digest(&payload)),
                                archive_sha256: hex::encode(Sha256::digest(bytes)),
                                source_url: LOCAL_SOURCE_URL.into(),
                                member: exe_entries[0].1.clone(),
                                archive_selection: None,
                            },
                            payload,
                            bluetooth_version: Some(bt_ver),
                            bt_signature: Some(expected_sig),
                        });
                    }
                }
                let names = format_member_names(&exe_entries);
                return Err(PackageError::LocalPackage(format!(
                    "opaque Windows .exe updater cannot be extracted automatically ({names}); please supply a .bin or .zip firmware package"
                )));
            }
            return Err(PackageError::LocalPackage(
                "ZIP archive contains no .bin firmware file".into(),
            ));
        }

        let (selected_index, selected_name) =
            select_bin_member(&bin_entries, product_id, model_code, spec)?;
        let payload = read_bounded_zip_entry(&mut archive, selected_index)?;
        validate_binary_structure(product_id, component, &payload)?;
        let version = parse_version_from_filename(&selected_name)
            .or_else(|| parse_version_from_filename(base_filename))
            .unwrap_or_else(|| "local".into());
        Ok(Self {
            info: PackageInfo {
                model: Model::Kk3Max,
                product_id: Some(product_id.to_owned()),
                component,
                version,
                payload_size: payload.len(),
                payload_sha256: hex::encode(Sha256::digest(&payload)),
                archive_sha256: hex::encode(Sha256::digest(bytes)),
                source_url: LOCAL_SOURCE_URL.into(),
                member: selected_name,
                archive_selection: None,
            },
            payload,
            bluetooth_version: None,
            bt_signature: None,
        })
    }

    #[must_use]
    pub fn info(&self) -> &PackageInfo {
        &self.info
    }

    pub(crate) fn bluetooth_version(&self) -> Option<u16> {
        self.bluetooth_version
    }

    /// Expected 16-byte Bluetooth `F1` hardware identity signature for this package, if any.
    #[must_use]
    pub const fn bluetooth_signature(&self) -> Option<[u8; 16]> {
        self.bt_signature
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Built-in release admitted by the compiled package catalog.
///
/// Archive-backed releases use [`ArchiveSelection`] with the same fixed parsers
/// and byte checks, supplied from an immutable archive-record snapshot.
#[derive(Debug, Serialize)]
pub struct Release {
    pub model: Model,
    pub component: Component,
    pub version: &'static str,
    pub archive: &'static str,
    pub archive_size: usize,
    pub archive_sha256: &'static str,
    pub source_url: &'static str,
    pub member: &'static str,
    member_size: usize,
    member_sha256: &'static str,
    payload_size: usize,
    payload_sha256: &'static str,
    #[serde(skip)]
    bluetooth_version: Option<u16>,
}

impl Release {
    /// Apply version direction policy to the selected reviewed release.
    ///
    /// # Errors
    ///
    /// Rejects malformed version text, including Bluetooth versions that cannot be
    /// represented by the protocol's unsigned 16-bit hundredths value.
    pub fn decision_for_installed(
        &self,
        installed: &str,
        policy: crate::version::VersionPolicy,
    ) -> Result<crate::version::VersionDecision, crate::version::UnknownVersion> {
        crate::version::release_decision(self.component, installed, self.version, policy)
    }

    /// Exact payload length pinned to this reviewed release.
    #[must_use]
    pub fn payload_size(&self) -> usize {
        self.payload_size
    }

    /// Exact selected member length pinned to this reviewed release.
    #[must_use]
    pub fn member_size(&self) -> usize {
        self.member_size
    }

    /// SHA-256 of the selected archive member pinned to this reviewed release.
    #[must_use]
    pub fn member_sha256(&self) -> &'static str {
        self.member_sha256
    }

    /// SHA-256 of the payload pinned to this reviewed release.
    #[must_use]
    pub fn payload_sha256(&self) -> &'static str {
        self.payload_sha256
    }
}

const MAIN_HASH: &str = "d1c7d485e1a29fd518d2a77c824c46a883bdd6c73c8126cca15bf5a1ec6d6ae4";

static RELEASES: [Release; 4] = [
    Release {
        model: Model::Kk3Max,
        component: Component::Main,
        version: "5.9",
        archive: "KK3_NS38_NS39_V5.9.zip",
        archive_size: 107_606,
        archive_sha256: "b4d3c74bc2b0f6570523f121d7d8feb8842f239bdfc5e87bffd7af6aee520b67",
        source_url: "https://www.gulikit.com/newsinfo/887152.html",
        member: "NS39_KK3_MAX_V5.9.bin",
        member_size: 51_500,
        member_sha256: MAIN_HASH,
        payload_size: 51_500,
        payload_sha256: MAIN_HASH,
        bluetooth_version: None,
    },
    Release {
        model: Model::Kk3Max,
        component: Component::Bluetooth,
        version: "5.07",
        archive: "GuliKit_NS38_NS39_NS59_BT_V5.07.zip",
        archive_size: 1_148_144,
        archive_sha256: "6ce3db166031d30ff9f61e83387c6f8cb0475eef57321c2347ee32afe9152dad",
        source_url: "https://www.gulikit.com/newsinfo/915900.html",
        member: "GuliKit_NS38_NS39_NS59_BT_V5.07.exe",
        member_size: 2_245_632,
        member_sha256: "3dc8fd352597de4b619efcf139933fbbccc5c1c335aa580455bf5f64f4b9c97a",
        payload_size: 345_088,
        payload_sha256: "2e0e89d458eb39f30eaa1ba9f4038039ad95c2eeed0e392ecfb0d5ece3441826",
        bluetooth_version: Some(507),
    },
    Release {
        model: Model::Kk3Max,
        component: Component::Bluetooth,
        version: "3.24",
        archive: "NS38_NS39_BT_V3.24.zip",
        archive_size: 1_163_538,
        archive_sha256: "1bcccf02448b9c92b5b69d82b168b951c883ea6d71ec6463127523d0b275ab30",
        source_url: "https://gulikit.com/filedownload/133023",
        member: "GuliKit_NS38_NS39_BT_V3.24.exe",
        member_size: 2_245_632,
        member_sha256: "38e24c9e49952fbba14764f688a020fb22a49786321382bc5a2ea76822addc2c",
        payload_size: 361_472,
        payload_sha256: "e540b990cd07df2deb91ac90d20428ddf7788a15f55d84aaaf88cdd99ea71606",
        bluetooth_version: Some(324),
    },
    Release {
        model: Model::Kk3Max,
        component: Component::Bluetooth,
        version: "3.23",
        archive: "NS39_BT_V3.23.zip",
        archive_size: 1_163_454,
        archive_sha256: "39d678170e8d86488d65eb815873c708ff31b096d69d93714a0177086d5db938",
        source_url: "https://gulikit.com/filedownload/123020",
        member: "NS39_BT_V3.23.exe",
        member_size: 2_245_632,
        member_sha256: "825cca9b36fa9078d8198f31ab4bf0ecebb4a6a8bd100303801ba1d1363c4dd6",
        payload_size: 361_472,
        payload_sha256: "783d206c08253c1e2291a8b0bc99b04f95fc4054c2215447a30933f623cf9dfe",
        bluetooth_version: Some(323),
    },
];

#[must_use]
pub fn catalog() -> &'static [Release] {
    &RELEASES
}

fn release_from_archive(
    bytes: &[u8],
    model: Model,
    component: Component,
) -> Result<&'static Release, PackageError> {
    let mut candidates = RELEASES
        .iter()
        .filter(|release| release.model == model && release.component == component);
    if !candidates
        .clone()
        .any(|release| bytes.len() == release.archive_size)
    {
        return Err(PackageError::Size {
            kind: "archive",
            expected: candidates.clone().next().unwrap().archive_size,
            actual: bytes.len(),
        });
    }
    let digest = Sha256::digest(bytes);
    candidates
        .find(|release| {
            bytes.len() == release.archive_size && digest_matches(&digest, release.archive_sha256)
        })
        .ok_or(PackageError::Digest { kind: "archive" })
}

fn digest_matches(actual: &[u8], expected_hex: &str) -> bool {
    let mut expected = [0; 32];
    hex::decode_to_slice(expected_hex, &mut expected).is_ok() && actual == expected
}

fn validate_archive_selection(data: &ArchiveSelectionData) -> Result<(), PackageError> {
    let invalid = PackageError::InvalidArchiveSelection;
    if data.archive_revision.len() != 40
        || !data
            .archive_revision
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(invalid("archive_revision"));
    }
    let component_path = match data.component {
        Component::Main => "base",
        Component::Bluetooth => "bluetooth",
    };
    if data.archive_size == 0
        || data.archive_size > MAX_ARCHIVE_SIZE as u64
        || data.member_size == 0
        || data.member_size > MAX_ARCHIVE_MEMBER_SIZE as u64
        || !valid_sha256(&data.archive_sha256)
        || !valid_sha256(&data.member_sha256)
        || data.source_url.len() > 2048
        || !data.source_url.starts_with("https://")
        || data.source_url.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(invalid("record fields"));
    }
    match data.parser {
        ArchiveParserKind::BluetoothPeAutoV1 => validate_bt_auto_selection(data),
        ArchiveParserKind::RawBinV1 => validate_raw_bin_selection(data, component_path),
        ArchiveParserKind::MainBinV1 | ArchiveParserKind::BluetoothPeV1 => {
            validate_kk3_selection(data, component_path)
        }
    }
}

fn validate_measured_payload(data: &ArchiveSelectionData) -> Result<(), PackageError> {
    if data.payload_size == 0
        || data.payload_size > MAX_ARCHIVE_MEMBER_SIZE as u64
        || !valid_sha256(&data.payload_sha256)
    {
        return Err(PackageError::InvalidArchiveSelection("record fields"));
    }
    Ok(())
}

fn validate_bt_auto_selection(data: &ArchiveSelectionData) -> Result<(), PackageError> {
    let invalid = PackageError::InvalidArchiveSelection;
    if data.component != Component::Bluetooth {
        return Err(invalid("component/parser or payload bounds"));
    }
    let product = data
        .product_id
        .as_deref()
        .filter(|slug| valid_product_slug(slug))
        .ok_or_else(|| invalid("product_id"))?;
    if data.bt_signature.is_none() {
        return Err(invalid("bt_signature"));
    }
    parse_canonical_version(Component::Bluetooth, &data.version)?;
    let expected_path = format!("/{product}/bluetooth/v{}/{}", data.version, data.archive);
    if !valid_raw_archive_filename(&data.archive)
        || !valid_exe_member(&data.firmware_member)
        || data.path != expected_path
    {
        return Err(invalid("record fields"));
    }
    if data.payload_size != 0 || !data.payload_sha256.is_empty() {
        return Err(invalid("component/parser or payload bounds"));
    }
    Ok(())
}

fn validate_raw_bin_selection(
    data: &ArchiveSelectionData,
    component_path: &str,
) -> Result<(), PackageError> {
    let invalid = PackageError::InvalidArchiveSelection;
    validate_measured_payload(data)?;
    if data.bt_signature.is_some() {
        return Err(invalid("bt_signature"));
    }
    let product = data
        .product_id
        .as_deref()
        .filter(|slug| valid_product_slug(slug))
        .ok_or_else(|| invalid("product_id"))?;
    if !valid_raw_version(&data.version) {
        return Err(invalid("version"));
    }
    let expected_path = format!(
        "/{product}/{component_path}/v{}/{}",
        data.version, data.archive
    );
    if !valid_raw_archive_filename(&data.archive)
        || !valid_raw_bin_member(&data.firmware_member)
        || data.path != expected_path
    {
        return Err(invalid("record fields"));
    }
    if data.member_size != data.payload_size || data.member_sha256 != data.payload_sha256 {
        return Err(invalid("component/parser or payload bounds"));
    }
    Ok(())
}

fn validate_kk3_selection(
    data: &ArchiveSelectionData,
    component_path: &str,
) -> Result<(), PackageError> {
    let invalid = PackageError::InvalidArchiveSelection;
    validate_measured_payload(data)?;
    if data.parser == ArchiveParserKind::MainBinV1 && data.bt_signature.is_some() {
        return Err(invalid("bt_signature"));
    }
    if data.product_id.as_deref().is_some_and(|id| id != "kk3-max") {
        return Err(invalid("product_id"));
    }
    parse_canonical_version(data.component, &data.version)?;
    let expected_path = format!(
        "/kk3-max/{component_path}/v{}/{}",
        data.version, data.archive
    );
    if !is_archive_filename(data.component, &data.version, &data.archive)
        || !is_firmware_member(data.component, &data.version, &data.firmware_member)
        || data.path != expected_path
    {
        return Err(invalid("record fields"));
    }
    match (data.component, data.parser) {
        (Component::Main, ArchiveParserKind::MainBinV1)
            if data.member_size == data.payload_size
                && data.member_sha256 == data.payload_sha256 =>
        {
            Ok(())
        }
        (Component::Bluetooth, ArchiveParserKind::BluetoothPeV1)
            if data.payload_size <= MAX_BLUETOOTH_PAYLOAD_SIZE as u64
                && data.payload_size.is_multiple_of(512) =>
        {
            Ok(())
        }
        _ => Err(invalid("component/parser or payload bounds")),
    }
}

fn valid_product_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn valid_raw_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
                && part.bytes().any(|byte| byte.is_ascii_digit())
        })
}

fn is_windows_reserved_char(character: char) -> bool {
    matches!(
        character,
        '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'
    )
}

fn is_windows_device_name(value: &str) -> bool {
    let stem = value
        .split('.')
        .next()
        .unwrap_or(value)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
        || ["COM", "LPT"].iter().any(|prefix| {
            stem.strip_prefix(prefix).is_some_and(|suffix| {
                suffix.len() == 1
                    && suffix
                        .bytes()
                        .next()
                        .is_some_and(|digit| (b'1'..=b'9').contains(&digit))
            })
        })
}

fn valid_raw_archive_filename(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value.to_ascii_lowercase().ends_with(".zip")
        && !value.ends_with('.')
        && !value.ends_with(' ')
        && !value.chars().any(char::is_control)
        && !value.chars().any(is_windows_reserved_char)
        && !is_windows_device_name(value)
}

fn valid_raw_bin_member(value: &str) -> bool {
    valid_safe_member_with_ext(value, ".bin")
}

fn valid_exe_member(value: &str) -> bool {
    valid_safe_member_with_ext(value, ".exe")
}

fn valid_safe_member_with_ext(value: &str, ext: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && !value.starts_with('/')
        && !value.contains('\\')
        && !value.ends_with('/')
        && value.to_ascii_lowercase().ends_with(ext)
        && value.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.ends_with('.')
                && !part.ends_with(' ')
                && !is_windows_device_name(part)
                && !part.chars().any(char::is_control)
                && !part.chars().any(is_windows_reserved_char)
        })
}

fn file_basename(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|part| !part.is_empty())
        .unwrap_or(path)
}

fn has_extension(name: &str, ext: &str) -> bool {
    file_basename(name)
        .rsplit_once('.')
        .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case(ext))
}

fn is_ignored_zip_entry(name: &str) -> bool {
    let normalized = name.replace('\\', "/");
    normalized.starts_with("__MACOSX/")
        || normalized.contains("/__MACOSX/")
        || normalized
            .rsplit('/')
            .next()
            .is_some_and(|base| base.starts_with("._"))
}

fn is_regular_unix_mode(mode: Option<u32>) -> bool {
    mode.is_none_or(|m| {
        let file_type = m & 0o170_000;
        file_type == 0 || file_type == 0o100_000
    })
}

fn read_bounded_zip_entry(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    index: usize,
) -> Result<Vec<u8>, PackageError> {
    let entry = archive.by_index(index)?;
    if entry.size() > MAX_ARCHIVE_MEMBER_SIZE as u64 {
        return Err(PackageError::Size {
            kind: "member",
            expected: MAX_ARCHIVE_MEMBER_SIZE,
            actual: usize::try_from(entry.size()).unwrap_or(usize::MAX),
        });
    }
    let mut data = Vec::new();
    entry
        .take(MAX_ARCHIVE_MEMBER_SIZE as u64 + 1)
        .read_to_end(&mut data)?;
    if data.is_empty() {
        return Err(PackageError::LocalPackage(
            "selected firmware member is empty".into(),
        ));
    }
    if data.len() > MAX_ARCHIVE_MEMBER_SIZE {
        return Err(PackageError::Size {
            kind: "member",
            expected: MAX_ARCHIVE_MEMBER_SIZE,
            actual: data.len(),
        });
    }
    Ok(data)
}

fn try_extract_local_bt_pe(
    archive: &mut zip::ZipArchive<Cursor<&[u8]>>,
    index: usize,
    expected_signature: &[u8; 16],
) -> Result<Option<(Vec<u8>, u16, String)>, PackageError> {
    let exe = match read_bounded_zip_entry(archive, index) {
        Ok(data) => data,
        Err(PackageError::Size { .. } | PackageError::LocalPackage(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let Ok((payload, version)) =
        extract_bluetooth_payload_auto(&exe, None, expected_signature, false)
    else {
        return Ok(None);
    };
    let label = format!("{}.{:02}", version / 100, version % 100);
    Ok(Some((payload, version, label)))
}

fn catalog_component_spec(
    product_id: &str,
    component: Component,
) -> Option<&'static crate::identity::ComponentSpec> {
    let entry = crate::identity::DeviceCatalog::shared().get(product_id)?;
    entry.components.iter().find(|spec| {
        let slot = match &spec.component {
            crate::profile::ComponentKind::Bluetooth => Component::Bluetooth,
            crate::profile::ComponentKind::Main | crate::profile::ComponentKind::Other(_) => {
                Component::Main
            }
        };
        slot == component
    })
}

fn select_bin_member(
    candidates: &[(usize, String)],
    product_id: &str,
    model_code: Option<&str>,
    spec: Option<&crate::identity::ComponentSpec>,
) -> Result<(usize, String), PackageError> {
    if candidates.is_empty() {
        return Err(PackageError::LocalPackage(
            "ZIP archive contains no .bin firmware file".into(),
        ));
    }
    if let Some(spec) = spec {
        let matching: Vec<(usize, String)> = candidates
            .iter()
            .filter(|(_, name)| spec.check_firmware_filename(name).is_ok())
            .cloned()
            .collect();
        if matching.len() == 1 {
            return Ok(matching[0].clone());
        }
        if matching.is_empty() {
            if candidates.len() == 1 {
                spec.check_firmware_filename(&candidates[0].1)
                    .map_err(PackageError::LocalPackage)?;
            }
            let names = format_member_names(candidates);
            return Err(PackageError::LocalPackage(format!(
                "ZIP archive contains no .bin file matching {product_id} (found: {names})"
            )));
        }
        return select_bin_member_by_token(&matching, product_id, model_code);
    }
    if candidates.len() == 1 {
        return Ok(candidates[0].clone());
    }
    select_bin_member_by_token(candidates, product_id, model_code)
}

fn select_bin_member_by_token(
    candidates: &[(usize, String)],
    product_id: &str,
    model_code: Option<&str>,
) -> Result<(usize, String), PackageError> {
    if let Some(code) = model_code.map(str::trim).filter(|code| !code.is_empty()) {
        let matches = filter_by_token(candidates, code);
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
        if matches.len() > 1 {
            let names = format_member_names(candidates);
            return Err(PackageError::LocalPackage(format!(
                "ZIP archive has multiple .bin files matching model code {code} for {product_id}; cannot choose automatically (found: {names})"
            )));
        }
    }
    let id = product_id.trim();
    if !id.is_empty() {
        let matches = filter_by_token(candidates, id);
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
    }
    let names = format_member_names(candidates);
    let hint = model_code
        .map(str::trim)
        .filter(|code| !code.is_empty())
        .map_or_else(
            || product_id.to_owned(),
            |code| format!("{product_id} / {code}"),
        );
    Err(PackageError::LocalPackage(format!(
        "ZIP archive contains multiple .bin files and none uniquely matched {hint} (found: {names})"
    )))
}

fn filter_by_token<'a>(candidates: &'a [(usize, String)], token: &str) -> Vec<&'a (usize, String)> {
    let needle = token.to_ascii_lowercase();
    let substring: Vec<_> = candidates
        .iter()
        .filter(|(_, name)| file_basename(name).to_ascii_lowercase().contains(&needle))
        .collect();
    if substring.len() <= 1 {
        return substring;
    }
    let bounded: Vec<_> = substring
        .iter()
        .copied()
        .filter(|(_, name)| {
            contains_bounded_token(&file_basename(name).to_ascii_lowercase(), &needle)
        })
        .collect();
    if bounded.is_empty() {
        substring
    } else {
        bounded
    }
}

fn contains_bounded_token(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    for start in 0..=hb.len() - nb.len() {
        if &hb[start..start + nb.len()] == nb {
            let left_ok = start == 0 || !hb[start - 1].is_ascii_alphanumeric();
            let right_ok =
                start + nb.len() == hb.len() || !hb[start + nb.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn format_member_names(entries: &[(usize, String)]) -> String {
    entries
        .iter()
        .map(|(_, name)| name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn parse_version_from_filename(filename: &str) -> Option<String> {
    let base = file_basename(filename);
    let stem = base.rfind('.').map_or(base, |dot| &base[..dot]);
    let bytes = stem.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if !matches!(b, b'v' | b'V') {
            continue;
        }
        let preceded_by_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if !preceded_by_boundary {
            continue;
        }
        let rest = &stem[i + 1..];
        let rest_bytes = rest.as_bytes();
        let mut end = 0;
        let mut has_digit = false;
        while end < rest_bytes.len() {
            let c = rest_bytes[end];
            if c.is_ascii_digit() {
                has_digit = true;
                end += 1;
            } else if c == b'.'
                && has_digit
                && rest_bytes.get(end + 1).is_some_and(u8::is_ascii_digit)
            {
                end += 1;
            } else {
                break;
            }
        }
        if !has_digit {
            continue;
        }
        if let Some(&letter) = rest_bytes.get(end)
            && letter.is_ascii_lowercase()
            && rest_bytes
                .get(end + 1)
                .is_none_or(|next| !next.is_ascii_alphanumeric())
        {
            end += 1;
        }
        return Some(rest[..end].to_owned());
    }
    None
}

fn parse_canonical_version(
    component: Component,
    version: &str,
) -> Result<(u16, u16), PackageError> {
    let invalid = || PackageError::InvalidArchiveSelection("version");
    let (major, minor) = version.split_once('.').ok_or_else(invalid)?;
    if version.bytes().filter(|byte| *byte == b'.').count() != 1
        || !canonical_integer(major)
        || match component {
            Component::Main => !canonical_integer(minor),
            Component::Bluetooth => {
                minor.len() != 2 || !minor.bytes().all(|byte| byte.is_ascii_digit())
            }
        }
    {
        return Err(invalid());
    }
    let major = major.parse::<u16>().map_err(|_| invalid())?;
    let minor = minor.parse::<u16>().map_err(|_| invalid())?;
    if component == Component::Bluetooth
        && (minor > 99
            || major
                .checked_mul(100)
                .and_then(|v| v.checked_add(minor))
                .is_none())
    {
        return Err(invalid());
    }
    Ok((major, minor))
}

fn canonical_integer(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_archive_filename(component: Component, version: &str, value: &str) -> bool {
    let stem = value.strip_suffix(".zip").unwrap_or_default();
    let accepted = match component {
        Component::Main => [
            format!("GuliKit_NS39_V{version}"),
            format!("GuliKit_NS39_V{version}a"),
            format!("KK3_NS38_NS39_V{version}"),
            format!("KK3_NS38_NS39_V{version}FIX"),
        ]
        .iter()
        .any(|candidate| stem == candidate),
        Component::Bluetooth => [
            format!("NS39_BT_V{version}"),
            format!("NS38_NS39_BT_V{version}"),
            format!("GuliKit_NS38_NS39_BT_V{version}"),
            format!("GuliKit_NS38_NS39_NS59_BT_V{version}"),
        ]
        .iter()
        .any(|candidate| stem == candidate),
    };
    accepted
        && value.len() <= 255
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn is_firmware_member(component: Component, version: &str, value: &str) -> bool {
    let name = match component {
        Component::Main => {
            value == format!("GuliKit_NS39_V{version}.bin")
                || value == format!("NS39_KK3_MAX_V{version}.bin")
        }
        Component::Bluetooth => [
            format!("NS39_BT_V{version}.exe"),
            format!("GuliKit_NS38_NS39_BT_V{version}.exe"),
            format!("GuliKit_NS38_NS39_NS59_BT_V{version}.exe"),
        ]
        .iter()
        .any(|candidate| value == candidate),
    };
    name && value.len() <= 255 && !value.contains('/') && !value.contains('\\')
}

fn verify_bytes(
    bytes: &[u8],
    size: usize,
    digest: &str,
    kind: &'static str,
) -> Result<(), PackageError> {
    if bytes.len() != size {
        return Err(PackageError::Size {
            kind,
            expected: size,
            actual: bytes.len(),
        });
    }
    if !digest_matches(&Sha256::digest(bytes), digest) {
        return Err(PackageError::Digest { kind });
    }
    Ok(())
}

fn read_member(bytes: &[u8], name: &str, size: usize) -> Result<Vec<u8>, PackageError> {
    // The complete original ZIP was checked against the reviewed digest
    // before parsing. Read one exact member into memory; never extract paths.
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
    let member = archive.by_name(name)?;
    if !member.is_file() || member.encrypted() {
        return Err(PackageError::InvalidMember);
    }
    if member.size() != size as u64 {
        return Err(PackageError::Size {
            kind: "member",
            expected: size,
            actual: usize::try_from(member.size()).unwrap_or(usize::MAX),
        });
    }
    let mut result = Vec::with_capacity(size);
    member.take(size as u64 + 1).read_to_end(&mut result)?;
    if result.len() != size {
        return Err(PackageError::Size {
            kind: "member",
            expected: size,
            actual: result.len(),
        });
    }
    Ok(result)
}

fn pe_bytes<'a>(
    image: &PeFile32<'a>,
    exe: &'a [u8],
    rva: u32,
    size: usize,
) -> Result<&'a [u8], PackageError> {
    let (offset, remaining) = image
        .section_table()
        .pe_file_range_at(rva)
        .ok_or(PackageError::EmbeddedRange)?;
    if size > remaining as usize {
        return Err(PackageError::EmbeddedRange);
    }
    let start = offset as usize;
    let end = start.checked_add(size).ok_or(PackageError::EmbeddedRange)?;
    exe.get(start..end).ok_or(PackageError::EmbeddedRange)
}

fn extract_bluetooth_payload(exe: &[u8], release: &Release) -> Result<Vec<u8>, PackageError> {
    let target = release
        .bluetooth_version
        .ok_or(PackageError::EmbeddedMetadata)?;
    extract_bluetooth_payload_for(
        exe,
        target,
        release.payload_size,
        &crate::version::BT_SIGNATURE,
    )
}

fn extract_bluetooth_payload_for(
    exe: &[u8],
    target: u16,
    payload_size: usize,
    expected_signature: &[u8; 16],
) -> Result<Vec<u8>, PackageError> {
    if payload_size == 0
        || payload_size > MAX_BLUETOOTH_PAYLOAD_SIZE
        || !payload_size.is_multiple_of(512)
    {
        return Err(PackageError::EmbeddedMetadata);
    }
    let image = PeFile32::parse(exe)?;
    let identity = pe_bytes(&image, exe, 0x17_32d0, 16)?;
    let version = pe_bytes(&image, exe, 0x17_32e0, 2)?;
    let length = pe_bytes(&image, exe, 0x17_32e4, 4)?;
    // The reviewed Bluetooth updater programs share this layout and identical
    // transport code. Signature, version and payload size belong to the selected archive.
    let size: u32 = payload_size
        .try_into()
        .map_err(|_| PackageError::EmbeddedRange)?;
    if identity != *expected_signature
        || version != target.to_le_bytes()
        || length != size.to_le_bytes()
    {
        return Err(PackageError::EmbeddedMetadata);
    }
    Ok(pe_bytes(&image, exe, 0x17_32f0, payload_size)?.to_vec())
}

fn extract_bluetooth_payload_auto(
    exe: &[u8],
    expected_version: Option<u16>,
    expected_signature: &[u8; 16],
    require_fot_magic: bool,
) -> Result<(Vec<u8>, u16), PackageError> {
    let image = PeFile32::parse(exe)?;
    let identity = pe_bytes(&image, exe, 0x17_32d0, 16)?;
    if identity != *expected_signature {
        return Err(PackageError::EmbeddedMetadata);
    }
    let version_bytes = pe_bytes(&image, exe, 0x17_32e0, 2)?;
    let length_bytes = pe_bytes(&image, exe, 0x17_32e4, 4)?;
    let version = u16::from_le_bytes([version_bytes[0], version_bytes[1]]);
    if let Some(expected) = expected_version
        && version != expected
    {
        return Err(PackageError::EmbeddedMetadata);
    }
    let length = u32::from_le_bytes([
        length_bytes[0],
        length_bytes[1],
        length_bytes[2],
        length_bytes[3],
    ]) as usize;
    if length == 0 || length > MAX_BLUETOOTH_PAYLOAD_SIZE || !length.is_multiple_of(512) {
        return Err(PackageError::EmbeddedMetadata);
    }
    let payload = pe_bytes(&image, exe, 0x17_32f0, length)?;
    if require_fot_magic && !payload.starts_with(b"FOT\0") {
        return Err(PackageError::EmbeddedMetadata);
    }
    Ok((payload.to_vec(), version))
}

const NS36_MAGIC: &[u8; 24] = b"GULIKIT_NS36_UPDATE_BIN\0";

/// Universal 32x32 GF(2) linear chaining matrix rows for KK/Elves Main `.bin` images.
///
/// Unmixes adjacent 32-bit LE words via `u[k] = w[k] ^ apply_t(w[k - 1])`.
const GULIKIT_T_ROWS: [u32; 32] = [
    0x73d0_5000, // bit  0
    0x8df7_5000, // bit  1
    0x0b65_5000, // bit  2
    0xf7d0_5000, // bit  3
    0x7800_0000, // bit  4
    0x8c83_5000, // bit  5
    0x9cd3_5000, // bit  6
    0x1be5_5000, // bit  7
    0x4627_0000, // bit  8
    0x0a44_5000, // bit  9
    0x6523_5000, // bit 10
    0x56a7_0000, // bit 11
    0x9f80_5000, // bit 12
    0x0410_0000, // bit 13
    0x2c10_0000, // bit 14
    0x9d23_5000, // bit 15
    0x54d5_0000, // bit 16
    0x3e77_0000, // bit 17
    0x2221_5000, // bit 18
    0xacd5_0000, // bit 19
    0xe127_5000, // bit 20
    0x1b65_5000, // bit 21
    0x6036_5000, // bit 22
    0xa644_5000, // bit 23
    0x3ab6_0000, // bit 24
    0x9b55_5000, // bit 25
    0x29a0_0000, // bit 26
    0xbed3_0000, // bit 27
    0x36a1_5000, // bit 28
    0x1d23_5000, // bit 29
    0x4f94_5000, // bit 30
    0x55a4_0000, // bit 31
];

fn apply_t(x: u32) -> u32 {
    let mut out = 0_u32;
    for (j, &row) in GULIKIT_T_ROWS.iter().enumerate() {
        if (x & row).count_ones() & 1 != 0 {
            out |= 1 << j;
        }
    }
    out
}

fn unmix_word(prev: u32, cur: u32) -> u32 {
    cur ^ apply_t(prev)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, PackageError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| PackageError::LocalPackage("firmware image is truncated".into()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn validate_cortex_m_vectors(
    payload: &[u8],
    offset: usize,
    label: &str,
) -> Result<(), PackageError> {
    let sp = read_u32_le(payload, offset)?;
    let reset = read_u32_le(payload, offset + 4)?;
    let irq0 = read_u32_le(payload, offset + 0x40)?;
    if !(0x2000_0000..=0x2002_0000).contains(&sp) || !sp.is_multiple_of(4) {
        return Err(PackageError::LocalPackage(format!(
            "{label} firmware has invalid Cortex-M initial stack pointer 0x{sp:08x}"
        )));
    }
    if reset & 1 == 0 || reset >= 0x0008_0000 {
        return Err(PackageError::LocalPackage(format!(
            "{label} firmware has invalid Cortex-M reset vector 0x{reset:08x}"
        )));
    }
    if irq0 & 1 == 0 || irq0 >= 0x0008_0000 {
        return Err(PackageError::LocalPackage(format!(
            "{label} firmware has invalid Cortex-M IRQ0 vector 0x{irq0:08x}"
        )));
    }
    Ok(())
}

fn validate_kk_elves_header(
    payload: &[u8],
    min_size: usize,
    max_size: usize,
    label: &str,
    check_words: impl FnOnce(&[u32; 14]) -> Result<(), PackageError>,
) -> Result<(), PackageError> {
    if payload.len() < 64
        || !payload.len().is_multiple_of(4)
        || !(min_size..=max_size).contains(&payload.len())
    {
        return Err(PackageError::LocalPackage(format!(
            "{label} firmware size {} is outside expected {min_size}..={max_size} 4-byte aligned bounds",
            payload.len()
        )));
    }
    let mut w = [0_u32; 14];
    for (i, slot) in w.iter_mut().enumerate() {
        *slot = read_u32_le(payload, i * 4)?;
    }
    check_words(&w)
}

fn canonical_product_id(product_id: &str) -> &str {
    match product_id {
        "kk3-max" => "ns39",
        "kk3-pro" => "ns38",
        "kk3-ns37" => "ns37",
        "kk2t" => "ns09t",
        "kingkong2" => "kingkong-2",
        "kingkong2-pro" => "kingkong-2-pro",
        "kingkong" => "kingkong-original",
        "kingkong-pro" => "kingkong-pro-original",
        "tt-pro" => "ns68",
        "tt-max" => "ns69",
        "elves" => "ns18",
        "elves-pro" => "ns19",
        "elves-2" => "ns58",
        "elves-2-pro" => "ns59",
        "goku-2" => "ns36",
        "hyperlink-2-pc05" => "pc05",
        "switch-2-dock-ns35" => "ns35",
        other => other,
    }
}

/// Validate static structural invariants for a product's raw `.bin` firmware payload.
///
/// Accepts either a catalog product ID (e.g. `"ns36"`, `"ns39"`) or an archive slug
/// (e.g. `"goku-2"`, `"kk3-max"`). Hard checks are limited to RE-verified format,
/// alignment, header, trailer, and vector-table invariants.
///
/// # Errors
/// Returns [`PackageError::LocalPackage`] when the payload violates a structural invariant
/// for its product family (truncated, wrong family, corrupted header/trailer, or cross-flash).
pub fn validate_binary_structure(
    product_id: &str,
    component: Component,
    payload: &[u8],
) -> Result<(), PackageError> {
    match canonical_product_id(product_id) {
        "ns35" => validate_ns35_structure(payload),
        "ns36" => validate_ns36_structure(payload),
        "pc05" => validate_pc05_structure(payload),
        "kk3-hyperlink-adapter" => validate_dg3_structure(payload),
        "ns39" | "ns38" | "ns09t" | "ns59" if component == Component::Main => {
            validate_gen2_main_structure(product_id, payload)
        }
        "kingkong-2"
        | "kingkong-2-pro"
        | "zen-pro"
        | "kingkong-original"
        | "kingkong-pro-original"
        | "ns18"
        | "ns19"
            if component == Component::Main =>
        {
            validate_gen1_main_structure(product_id, payload)
        }
        "ns58" if component == Component::Main => validate_ns58_main_structure(payload),
        "ns68" | "ns69" | "es" | "es-pro" | "es-max" => validate_tt_es_bounds(product_id, payload),
        _ => Ok(()),
    }
}

fn validate_ns35_structure(payload: &[u8]) -> Result<(), PackageError> {
    let app_slice = crate::ns35::extract_app_payload(payload)
        .map_err(|error| PackageError::LocalPackage(error.to_string()))?;
    crate::ns35::verify_app_trailer(app_slice)
        .map_err(|error| PackageError::LocalPackage(error.to_string()))?;
    Ok(())
}

fn validate_ns36_structure(payload: &[u8]) -> Result<(), PackageError> {
    if !(32 * 1024..=512 * 1024).contains(&payload.len()) || payload.len() < 0x1_c004 {
        return Err(PackageError::LocalPackage(format!(
            "NS36 firmware size {} is outside expected 32..=512 KiB bounds",
            payload.len()
        )));
    }
    if !payload.starts_with(NS36_MAGIC) {
        return Err(PackageError::LocalPackage(
            "NS36 firmware is missing the GULIKIT_NS36_UPDATE_BIN header".into(),
        ));
    }
    let len1 = read_u32_le(payload, 0x20)? as usize;
    let len2 = read_u32_le(payload, 0x24)? as usize;
    let sec1_ok = len1 > 0
        && 0x1000_usize
            .checked_add(len1)
            .is_some_and(|end| end <= 0x1_c000);
    let sec2_ok = len2 > 0
        && 0x1_c000_usize
            .checked_add(len2)
            .is_some_and(|end| end <= payload.len());
    if !sec1_ok || !sec2_ok {
        return Err(PackageError::LocalPackage(
            "NS36 firmware section lengths are out of bounds".into(),
        ));
    }
    if payload[0x28..0x1000].iter().any(|&b| b != 0xff) {
        return Err(PackageError::LocalPackage(
            "NS36 firmware header padding (0x28..0x1000) must be 0xFF".into(),
        ));
    }
    validate_cortex_m_vectors(payload, 0x1000, "NS36")?;
    let rv_entry = read_u32_le(payload, 0x1_c000)?;
    if rv_entry & 0x7f != 0x6f {
        return Err(PackageError::LocalPackage(format!(
            "NS36 coprocessor entry 0x{rv_entry:08x} at 0x1c000 is not a RISC-V JAL instruction"
        )));
    }
    Ok(())
}

fn validate_pc05_structure(payload: &[u8]) -> Result<(), PackageError> {
    if !(32 * 1024..=512 * 1024).contains(&payload.len()) || !payload.len().is_multiple_of(4) {
        return Err(PackageError::LocalPackage(format!(
            "PC05 firmware size {} is outside expected 32..=512 KiB 4-byte aligned bounds",
            payload.len()
        )));
    }
    if payload.starts_with(NS36_MAGIC) {
        return Err(PackageError::LocalPackage(
            "firmware carries an NS36 header and cannot be used for PC05".into(),
        ));
    }
    validate_cortex_m_vectors(payload, 0, "PC05")?;
    if !contains_bytes(payload, b"GuliKit PC05") {
        return Err(PackageError::LocalPackage(
            "PC05 firmware is missing the 'GuliKit PC05' model marker".into(),
        ));
    }
    Ok(())
}

fn validate_dg3_structure(payload: &[u8]) -> Result<(), PackageError> {
    if !(32 * 1024..=512 * 1024).contains(&payload.len()) || !payload.len().is_multiple_of(4) {
        return Err(PackageError::LocalPackage(format!(
            "DG3 firmware size {} is outside expected 32..=512 KiB 4-byte aligned bounds",
            payload.len()
        )));
    }
    if payload.starts_with(NS36_MAGIC) || contains_bytes(payload, b"GuliKit PC05") {
        return Err(PackageError::LocalPackage(
            "firmware belongs to another adapter (NS36/PC05) and cannot be used for DG3".into(),
        ));
    }
    validate_cortex_m_vectors(payload, 0, "DG3")?;
    if !contains_bytes(payload, b"GuliKit USB Dongle") && !contains_bytes(payload, b"BR6000") {
        return Err(PackageError::LocalPackage(
            "DG3 firmware is missing expected 'GuliKit USB Dongle' or 'BR6000' marker".into(),
        ));
    }
    Ok(())
}

fn validate_gen2_main_structure(product_id: &str, payload: &[u8]) -> Result<(), PackageError> {
    validate_kk_elves_header(payload, 36 * 1024, 64 * 1024, product_id, |w| {
        for k in [4, 5, 6, 7, 8, 9, 10, 12, 13] {
            let u = unmix_word(w[k - 1], w[k]);
            if u != 0 {
                return Err(PackageError::LocalPackage(format!(
                    "{product_id} Main firmware failed Gen-2 vector invariant at word {k} (got 0x{u:08x}, expected 0)"
                )));
            }
        }
        Ok(())
    })
}

fn validate_gen1_main_structure(product_id: &str, payload: &[u8]) -> Result<(), PackageError> {
    validate_kk_elves_header(payload, 16 * 1024, 40 * 1024, product_id, |w| {
        let u4 = unmix_word(w[3], w[4]);
        if u4 != 0xffff_fdff {
            return Err(PackageError::LocalPackage(format!(
                "{product_id} Main firmware failed Gen-1 vector invariant at word 4 (got 0x{u4:08x}, expected 0xfffffdff)"
            )));
        }
        for k in [5, 6, 7, 8, 9, 10, 13] {
            let u = unmix_word(w[k - 1], w[k]);
            if u != 0x40f5_e239 {
                return Err(PackageError::LocalPackage(format!(
                    "{product_id} Main firmware failed Gen-1 vector invariant at word {k} (got 0x{u:08x}, expected 0x40f5e239)"
                )));
            }
        }
        Ok(())
    })
}

fn validate_ns58_main_structure(payload: &[u8]) -> Result<(), PackageError> {
    validate_kk_elves_header(payload, 36 * 1024, 64 * 1024, "ns58", |w| {
        for k in [7, 8, 9, 10, 13] {
            let u = unmix_word(w[k - 1], w[k]);
            if u != 0 {
                return Err(PackageError::LocalPackage(format!(
                    "NS58 Main firmware failed Elves 2 vector invariant at word {k} (got 0x{u:08x}, expected 0)"
                )));
            }
        }
        if unmix_word(w[3], w[4]) == 0 {
            return Err(PackageError::LocalPackage(
                "NS58 Main firmware failed Elves 2 vector invariant (word 4 must be non-zero)"
                    .into(),
            ));
        }
        Ok(())
    })
}

fn validate_tt_es_bounds(product_id: &str, payload: &[u8]) -> Result<(), PackageError> {
    if !(16_384..=262_144).contains(&payload.len()) || !payload.len().is_multiple_of(4) {
        return Err(PackageError::LocalPackage(format!(
            "{product_id} firmware size {} is outside expected 16..=256 KiB 4-byte aligned bounds",
            payload.len()
        )));
    }
    Ok(())
}

fn parse_bluetooth_version(version: &str) -> Result<u16, PackageError> {
    let (major, minor) = parse_canonical_version(Component::Bluetooth, version)?;
    major
        .checked_mul(100)
        .and_then(|value| value.checked_add(minor))
        .ok_or(PackageError::InvalidArchiveSelection("version"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::{ZipWriter, write::SimpleFileOptions};

    fn main_selection(archive: &[u8], member: &[u8]) -> ArchiveSelection {
        ArchiveSelection::try_from(ArchiveSelectionData {
            archive_revision: "0123456789012345678901234567890123456789".into(),
            path: "/kk3-max/base/v3.1/GuliKit_NS39_V3.1.zip".into(),
            product_id: None,
            component: Component::Main,
            version: "3.1".into(),
            archive: "GuliKit_NS39_V3.1.zip".into(),
            archive_size: archive.len() as u64,
            archive_sha256: hex::encode(Sha256::digest(archive)),
            firmware_member: "GuliKit_NS39_V3.1.bin".into(),
            member_size: member.len() as u64,
            member_sha256: hex::encode(Sha256::digest(member)),
            payload_size: member.len() as u64,
            payload_sha256: hex::encode(Sha256::digest(member)),
            source_url: "https://www.gulikit.com/newsinfo/887152.html".into(),
            parser: ArchiveParserKind::MainBinV1,
            bt_signature: None,
        })
        .unwrap()
    }

    fn bluetooth_selection(archive: &[u8], member: &[u8], payload: &[u8]) -> ArchiveSelection {
        ArchiveSelection::try_from(ArchiveSelectionData {
            archive_revision: "0123456789012345678901234567890123456789".into(),
            path: "/kk3-max/bluetooth/v3.24/NS38_NS39_BT_V3.24.zip".into(),
            product_id: None,
            component: Component::Bluetooth,
            version: "3.24".into(),
            archive: "NS38_NS39_BT_V3.24.zip".into(),
            archive_size: archive.len() as u64,
            archive_sha256: hex::encode(Sha256::digest(archive)),
            firmware_member: "GuliKit_NS38_NS39_BT_V3.24.exe".into(),
            member_size: member.len() as u64,
            member_sha256: hex::encode(Sha256::digest(member)),
            payload_size: payload.len() as u64,
            payload_sha256: hex::encode(Sha256::digest(payload)),
            source_url: "https://www.gulikit.com/newsinfo/887152.html".into(),
            parser: ArchiveParserKind::BluetoothPeV1,
            bt_signature: None,
        })
        .unwrap()
    }

    fn zip_member(name: &str, bytes: &[u8]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(name, SimpleFileOptions::default()).unwrap();
        zip.write_all(bytes).unwrap();
        zip.finish().unwrap().into_inner()
    }

    fn synthetic_bt_pe(version: u16, size: usize) -> Vec<u8> {
        synthetic_bt_pe_with_sig(&crate::version::BT_SIGNATURE, version, size, false)
    }

    fn synthetic_bt_pe_with_sig(
        sig: &[u8; 16],
        version: u16,
        size: usize,
        fot_magic: bool,
    ) -> Vec<u8> {
        let total = 0x600 + size;
        let data_size = u32::try_from(total - 0x200).unwrap();
        let mut bytes = vec![0; total];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x14c_u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&224_u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x10b_u16.to_le_bytes());
        let section = 0x178;
        bytes[section..section + 5].copy_from_slice(b".data");
        bytes[section + 8..section + 12].copy_from_slice(&data_size.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x17_3000_u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&data_size.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x4d0..0x4e0].copy_from_slice(sig);
        bytes[0x4e0..0x4e2].copy_from_slice(&version.to_le_bytes());
        bytes[0x4e4..0x4e8].copy_from_slice(&u32::try_from(size).unwrap().to_le_bytes());
        bytes[0x4f0..0x4f0 + size].fill(0xa5);
        if fot_magic && size >= 4 {
            bytes[0x4f0..0x4f4].copy_from_slice(b"FOT\0");
        }
        bytes
    }

    fn mix_chain(u_words: &[u32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(u_words.len() * 4);
        let mut prev = 0_u32;
        for (i, &u) in u_words.iter().enumerate() {
            let w = if i == 0 { u } else { u ^ apply_t(prev) };
            out.extend_from_slice(&w.to_le_bytes());
            prev = w;
        }
        out
    }

    fn synthetic_gen2_main(size: usize) -> Vec<u8> {
        let mut u = vec![0_u32; size / 4];
        u[0] = 0xeb01_abfc;
        u[1] = 0xe5e7_7015;
        mix_chain(&u)
    }

    fn synthetic_gen1_main(size: usize) -> Vec<u8> {
        let mut u = vec![0_u32; size / 4];
        u[0] = 0x9d8c_7bda;
        u[1] = 0xc82d_cc2d;
        u[4] = 0xffff_fdff;
        for k in [5, 6, 7, 8, 9, 10, 13] {
            u[k] = 0x40f5_e239;
        }
        mix_chain(&u)
    }

    fn synthetic_ns58_main(size: usize) -> Vec<u8> {
        let mut u = vec![0_u32; size / 4];
        u[0] = 0xad78_ea06;
        u[1] = 0x3374_c4a5;
        u[4] = 0xc463_065f;
        mix_chain(&u)
    }

    fn synthetic_pc05(size: usize) -> Vec<u8> {
        let mut buf = vec![0_u8; size];
        buf[0..4].copy_from_slice(&0x2000_0000_u32.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0000_0231_u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(&0x0001_0a81_u32.to_le_bytes());
        buf[0x100..0x100 + 12].copy_from_slice(b"GuliKit PC05");
        buf
    }

    fn synthetic_dg3(size: usize) -> Vec<u8> {
        let mut buf = vec![0_u8; size];
        buf[0..4].copy_from_slice(&0x2000_ee88_u32.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0000_0225_u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(&0x0001_0a69_u32.to_le_bytes());
        buf[0x100..0x100 + 18].copy_from_slice(b"GuliKit USB Dongle");
        buf
    }

    fn synthetic_ns36() -> Vec<u8> {
        let mut buf = vec![0xff_u8; 0x2_0000];
        buf[..24].copy_from_slice(NS36_MAGIC);
        buf[0x20..0x24].copy_from_slice(&0x1_0000_u32.to_le_bytes());
        buf[0x24..0x28].copy_from_slice(&0x0_2000_u32.to_le_bytes());
        buf[0x1000..0x1004].copy_from_slice(&0x2000_0000_u32.to_le_bytes());
        buf[0x1004..0x1008].copy_from_slice(&0x0000_0231_u32.to_le_bytes());
        buf[0x1040..0x1044].copy_from_slice(&0x0001_0a81_u32.to_le_bytes());
        buf[0x1_c000..0x1_c004].copy_from_slice(&0x7600_006f_u32.to_le_bytes());
        buf
    }

    fn synthetic_ns35() -> Vec<u8> {
        let mut buf = vec![0_u8; crate::ns35::FULL_IMAGE_SIZE];
        let crc_start = crate::ns35::APP_SLICE_OFFSET + crate::ns35::TRAILER_CRC_START;
        let crc_end = crate::ns35::APP_SLICE_OFFSET + crate::ns35::TRAILER_CRC_END;
        let crc = crate::ns35::crc32_jamcrc(&buf[crc_start..crc_end]);
        buf[crc_end..crc_end + 4].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    #[test]
    fn archive_selection_rejects_unbounded_or_noncanonical_metadata() {
        let member = b"arbitrary reviewed raw BIN";
        let archive = zip_member("GuliKit_NS39_V3.1.bin", member);
        let valid = main_selection(&archive, member).data().clone();

        let mut malformed = valid.clone();
        malformed.archive_revision = "bad".into();
        assert!(ArchiveSelection::try_from(malformed).is_err());
        let mut malformed = valid.clone();
        malformed.path = "/kk3-max/base/v03.1/GuliKit_NS39_V3.1.zip".into();
        assert!(ArchiveSelection::try_from(malformed).is_err());
        let mut malformed = valid.clone();
        malformed.component = Component::Bluetooth;
        assert!(ArchiveSelection::try_from(malformed).is_err());
        let mut malformed = valid.clone();
        malformed.parser = ArchiveParserKind::BluetoothPeV1;
        assert!(ArchiveSelection::try_from(malformed).is_err());
        let mut malformed = valid.clone();
        malformed.firmware_member = "NS38.bin".into();
        assert!(ArchiveSelection::try_from(malformed).is_err());
        let mut malformed = valid.clone();
        malformed.archive_sha256 = "A".repeat(64);
        assert!(ArchiveSelection::try_from(malformed).is_err());
        let mut malformed = valid;
        malformed.payload_size += 1;
        assert!(ArchiveSelection::try_from(malformed).is_err());
    }

    #[test]
    fn archive_selection_accepts_reviewed_ns39_member_name_families() {
        let archive = b"zip";
        let digest = hex::encode(Sha256::digest(archive));
        for (component, version, filename, member, parser, member_size, payload_size) in [
            (
                Component::Main,
                "3.6",
                "GuliKit_NS39_V3.6a.zip",
                "GuliKit_NS39_V3.6.bin",
                ArchiveParserKind::MainBinV1,
                3,
                3,
            ),
            (
                Component::Main,
                "5.9",
                "KK3_NS38_NS39_V5.9.zip",
                "NS39_KK3_MAX_V5.9.bin",
                ArchiveParserKind::MainBinV1,
                3,
                3,
            ),
            (
                Component::Bluetooth,
                "3.23",
                "NS39_BT_V3.23.zip",
                "NS39_BT_V3.23.exe",
                ArchiveParserKind::BluetoothPeV1,
                3,
                512,
            ),
            (
                Component::Bluetooth,
                "3.24",
                "NS38_NS39_BT_V3.24.zip",
                "GuliKit_NS38_NS39_BT_V3.24.exe",
                ArchiveParserKind::BluetoothPeV1,
                3,
                512,
            ),
            (
                Component::Bluetooth,
                "5.07",
                "GuliKit_NS38_NS39_NS59_BT_V5.07.zip",
                "GuliKit_NS38_NS39_NS59_BT_V5.07.exe",
                ArchiveParserKind::BluetoothPeV1,
                3,
                512,
            ),
        ] {
            let component_path = if component == Component::Main {
                "base"
            } else {
                "bluetooth"
            };
            let data = ArchiveSelectionData {
                archive_revision: "0123456789012345678901234567890123456789".into(),
                path: format!("/kk3-max/{component_path}/v{version}/{filename}"),
                product_id: None,
                component,
                version: version.into(),
                archive: filename.into(),
                archive_size: archive.len() as u64,
                archive_sha256: digest.clone(),
                firmware_member: member.into(),
                member_size,
                member_sha256: "11".repeat(32),
                payload_size,
                payload_sha256: if component == Component::Main {
                    "11".repeat(32)
                } else {
                    "22".repeat(32)
                },
                source_url: "https://www.gulikit.com/newsinfo/887152.html".into(),
                parser,
                bt_signature: None,
            };
            assert!(
                ArchiveSelection::try_from(data.clone()).is_ok(),
                "rejected {component:?} {version} {filename} {member}: {:?}",
                ArchiveSelection::try_from(data).err()
            );
        }
    }

    #[test]
    fn selected_main_bin_is_verified_as_bounded_raw_payload_with_selected_target() {
        let member = b"raw main bytes without an embedded version header";
        let archive = zip_member("GuliKit_NS39_V3.1.bin", member);
        let selection = main_selection(&archive, member);
        let package = VerifiedPackage::inspect_selected(&archive, &selection).unwrap();

        assert_eq!(package.payload(), member);
        assert_eq!(package.info().version, "3.1");
        assert!(package.info().matches_archive_selection(&selection));
        assert_eq!(
            package
                .info()
                .decision_for_installed("5.8", crate::version::VersionPolicy::AllowDowngrade)
                .unwrap(),
            crate::version::VersionDecision::Eligible
        );
        assert!(VerifiedPackage::inspect_selected(b"changed archive", &selection).is_err());
        let mut serialized = serde_json::to_value(&selection).unwrap();
        serialized["path"] = "/kk3-max/base/v9.9/forged.zip".into();
        assert!(serde_json::from_value::<ArchiveSelection>(serialized).is_err());
    }

    #[test]
    fn selected_bluetooth_pe_checks_actual_version_length_and_payload() {
        let firmware = synthetic_bt_pe(324, 512);
        let payload = &firmware[0x4f0..0x4f0 + 512];
        let archive = zip_member("GuliKit_NS38_NS39_BT_V3.24.exe", &firmware);
        let selection = bluetooth_selection(&archive, &firmware, payload);
        let package = VerifiedPackage::inspect_selected(&archive, &selection).unwrap();

        assert_eq!(package.payload(), payload);
        assert!(package.info().matches_archive_selection(&selection));

        let wrong_version = synthetic_bt_pe(323, 512);
        let wrong_archive = zip_member("GuliKit_NS38_NS39_BT_V3.24.exe", &wrong_version);
        assert!(VerifiedPackage::inspect_selected(&wrong_archive, &selection).is_err());
    }

    #[test]
    fn legacy_package_info_omits_optional_archive_selection() {
        let info = PackageInfo {
            model: Model::Kk3Max,
            product_id: None,
            component: Component::Main,
            version: "5.9".into(),
            payload_size: 1,
            payload_sha256: "00".repeat(32),
            archive_sha256: "00".repeat(32),
            source_url: "https://www.gulikit.com/".into(),
            member: "NS39_KK3_MAX_V5.9.bin".into(),
            archive_selection: None,
        };
        let value = serde_json::to_value(info).unwrap();
        assert!(value.get("archive_selection").is_none());
    }

    #[test]
    fn catalog_bounds_and_target_versions_match_the_reviewed_release_metadata() {
        let mut archives = std::collections::BTreeSet::new();
        for release in catalog() {
            assert!(release.archive_size <= MAX_ARCHIVE_SIZE);
            assert!(archives.insert(release.archive_sha256));
            if let Some(version) = release.bluetooth_version {
                assert_eq!(
                    format!("{}.{:02}", version / 100, version % 100),
                    release.version
                );
                assert!(release.payload_size > 0 && release.payload_size.is_multiple_of(512));
            }
        }
    }
    #[test]
    fn rejects_an_unreviewed_archive_before_zip_parsing() {
        let bytes = vec![0; 107_606];
        assert!(matches!(
            VerifiedPackage::inspect(&bytes, Model::Kk3Max, Component::Main),
            Err(PackageError::Digest { kind: "archive" })
        ));
    }

    #[test]
    fn rejects_truncated_oversized_and_raw_payload_inputs() {
        for size in [0, 51_500, 107_605, MAX_ARCHIVE_SIZE + 1] {
            assert!(matches!(
                VerifiedPackage::inspect(&vec![0; size], Model::Kk3Max, Component::Main),
                Err(PackageError::Size {
                    kind: "archive",
                    ..
                })
            ));
        }
    }

    fn synthetic_zip() -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in [("NS38.bin", &b"wrong"[..]), ("NS39.bin", &b"abc"[..])] {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn reads_only_the_exact_member_and_checks_its_size() {
        let bytes = synthetic_zip();
        assert_eq!(read_member(&bytes, "NS39.bin", 3).unwrap(), b"abc");
        assert!(matches!(
            read_member(&bytes, "NS39.bin", 4),
            Err(PackageError::Size { kind: "member", .. })
        ));
        assert!(matches!(
            read_member(&bytes, "missing.bin", 3),
            Err(PackageError::Archive(_))
        ));
    }

    #[test]
    fn checks_member_and_payload_digests_independently() {
        const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify_bytes(b"abc", 3, ABC, "payload").is_ok());
        assert!(matches!(
            verify_bytes(b"abd", 3, ABC, "payload"),
            Err(PackageError::Digest { kind: "payload" })
        ));
        assert!(matches!(
            verify_bytes(b"ab", 3, ABC, "member"),
            Err(PackageError::Size { kind: "member", .. })
        ));
    }

    #[test]
    fn malformed_executables_are_rejected_by_the_pe_parser() {
        assert!(matches!(
            extract_bluetooth_payload(b"not a PE executable", &RELEASES[1]),
            Err(PackageError::Executable(_))
        ));
    }

    fn zip_members(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in entries {
            zip.start_file(*name, SimpleFileOptions::default()).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn raw_bin_selection(
        product: &str,
        component: Component,
        version: &str,
        archive_name: &str,
        member_name: &str,
        archive: &[u8],
        member: &[u8],
    ) -> ArchiveSelection {
        let component_path = match component {
            Component::Main => "base",
            Component::Bluetooth => "bluetooth",
        };
        ArchiveSelection::try_from(ArchiveSelectionData {
            archive_revision: "0123456789abcdef0123456789abcdef01234567".into(),
            path: format!("/{product}/{component_path}/v{version}/{archive_name}"),
            product_id: Some(product.into()),
            component,
            version: version.into(),
            archive: archive_name.into(),
            archive_size: archive.len() as u64,
            archive_sha256: hex::encode(Sha256::digest(archive)),
            firmware_member: member_name.into(),
            member_size: member.len() as u64,
            member_sha256: hex::encode(Sha256::digest(member)),
            payload_size: member.len() as u64,
            payload_sha256: hex::encode(Sha256::digest(member)),
            source_url: "https://www.gulikit.com/newsinfo/887152.html".into(),
            parser: ArchiveParserKind::RawBinV1,
            bt_signature: None,
        })
        .unwrap()
    }

    #[test]
    fn raw_bin_v1_verifies_non_kk3_archive_records_and_round_trips_product_id() {
        let member = synthetic_gen2_main(48 * 1024);
        let archive = zip_member("NS38_KK3_PRO_V5.8.bin", &member);
        let selection = raw_bin_selection(
            "kk3-pro",
            Component::Main,
            "5.8",
            "KK3_NS38_NS39_V5.8.zip",
            "NS38_KK3_PRO_V5.8.bin",
            &archive,
            &member,
        );
        let package = VerifiedPackage::inspect_selected(&archive, &selection).unwrap();
        assert_eq!(package.payload(), member.as_slice());
        assert_eq!(package.info().product_id.as_deref(), Some("kk3-pro"));
        assert!(package.info().matches_archive_selection(&selection));

        // Ensure mismatched product_id breaks matches_archive_selection.
        let mut wrong_info = package.info().clone();
        wrong_info.product_id = Some("tt-max".into());
        assert!(!wrong_info.matches_archive_selection(&selection));

        // JSON round-trip preserves product_id for RawBinV1.
        let encoded = serde_json::to_value(package.info()).unwrap();
        assert_eq!(encoded["product_id"], "kk3-pro");
        let decoded: PackageInfo = serde_json::from_value(encoded).unwrap();
        assert!(decoded.matches_archive_selection(&selection));

        // Also accepts nested .BIN member and alphanumeric version for Bluetooth.
        let bt_member = b"raw bt firmware";
        let bt_archive = zip_member("nested/board.BIN", bt_member);
        let bt_selection = raw_bin_selection(
            "hyperlink-2-pc05",
            Component::Bluetooth,
            "00.00.7E.10",
            "Hyperlink2_V00.00.7E.10.zip",
            "nested/board.BIN",
            &bt_archive,
            bt_member,
        );
        let bt_pkg = VerifiedPackage::inspect_selected(&bt_archive, &bt_selection);
        assert!(bt_pkg.is_err(), "invalid PC05 bytes must be rejected");
        let valid_pc05 = synthetic_pc05(40 * 1024);
        let pc05_archive = zip_member("nested/board.BIN", &valid_pc05);
        let pc05_selection = raw_bin_selection(
            "hyperlink-2-pc05",
            Component::Main,
            "2.0",
            "Hyperlink2_V2.0.zip",
            "nested/board.BIN",
            &pc05_archive,
            &valid_pc05,
        );
        let pc05_pkg = VerifiedPackage::inspect_selected(&pc05_archive, &pc05_selection).unwrap();
        assert_eq!(pc05_pkg.payload(), valid_pc05.as_slice());
        assert_eq!(
            pc05_pkg.info().product_id.as_deref(),
            Some("hyperlink-2-pc05")
        );
    }

    #[test]
    fn raw_bin_v1_rejects_missing_product_id_or_unsafe_member_paths() {
        let member = b"raw";
        let archive = zip_member("board.bin", member);
        let valid = raw_bin_selection(
            "tt-max",
            Component::Main,
            "2.0",
            "TT_MAX_V2.0.zip",
            "board.bin",
            &archive,
            member,
        )
        .data()
        .clone();

        let mut missing_product = valid.clone();
        missing_product.product_id = None;
        assert!(ArchiveSelection::try_from(missing_product).is_err());

        let mut wrong_path = valid.clone();
        wrong_path.path = "/other/base/v2.0/TT_MAX_V2.0.zip".into();
        assert!(ArchiveSelection::try_from(wrong_path).is_err());

        let mut traversal = valid.clone();
        traversal.firmware_member = "../board.bin".into();
        assert!(ArchiveSelection::try_from(traversal).is_err());

        let mut non_bin = valid;
        non_bin.firmware_member = "updater.exe".into();
        assert!(ArchiveSelection::try_from(non_bin).is_err());
    }

    #[test]
    fn legacy_json_without_product_id_deserializes_with_none() {
        let json = serde_json::json!({
            "model": "kk3-max",
            "component": "main",
            "version": "5.9",
            "payload_size": 1,
            "payload_sha256": "00".repeat(32),
            "archive_sha256": "00".repeat(32),
            "source_url": "https://www.gulikit.com/",
            "member": "NS39_KK3_MAX_V5.9.bin"
        });
        let info: PackageInfo = serde_json::from_value(json).unwrap();
        assert_eq!(info.product_id, None);
        let encoded = serde_json::to_value(&info).unwrap();
        assert!(encoded.get("product_id").is_none());
    }

    #[test]
    fn inspect_untested_local_handles_raw_bin_and_single_bin_zip() {
        let raw_pc05 = synthetic_pc05(40 * 1024);
        let pkg = VerifiedPackage::inspect_untested_local(
            &raw_pc05,
            "Hyperlink2_PC05_V2.0.bin",
            "pc05",
            Some("PC05"),
            Component::Main,
        )
        .unwrap();
        assert_eq!(pkg.payload(), raw_pc05.as_slice());
        assert_eq!(pkg.info().product_id.as_deref(), Some("pc05"));
        assert_eq!(pkg.info().version, "2.0");
        assert_eq!(pkg.info().source_url, "local://untested");

        let raw_ns35 = synthetic_ns35();
        let no_ver = VerifiedPackage::inspect_untested_local(
            &raw_ns35,
            "NS35_custom_firmware.bin",
            "ns35",
            Some("NS35"),
            Component::Main,
        )
        .unwrap();
        assert_eq!(no_ver.info().version, "local");

        let zip = zip_members(&[
            ("__MACOSX/._Dock_NS35_V05.bin", b"appledouble"),
            ("._hidden.bin", b"appledouble"),
            ("Dock_NS35_V05.bin", &raw_ns35),
        ]);
        let zip_pkg = VerifiedPackage::inspect_untested_local(
            &zip,
            "dock.zip",
            "ns35",
            Some("NS35"),
            Component::Main,
        )
        .unwrap();
        assert_eq!(zip_pkg.payload(), raw_ns35.as_slice());
        assert_eq!(zip_pkg.info().member, "Dock_NS35_V05.bin");
        assert_eq!(zip_pkg.info().version, "05");
        assert_eq!(
            zip_pkg.info().archive_sha256,
            hex::encode(Sha256::digest(&zip))
        );
    }

    #[test]
    fn inspect_untested_local_disambiguates_multi_bin_zip_by_model_code() {
        let ns38_bytes = synthetic_gen2_main(48 * 1024);
        let ns39_bytes = synthetic_gen2_main(50 * 1024);
        let archive = zip_members(&[
            ("NS38_KK3_PRO_V5.8.bin", &ns38_bytes),
            ("NS39_KK3_MAX_V5.9.bin", &ns39_bytes),
            ("__MACOSX/._NS38_KK3_PRO_V5.8.bin", b"junk"),
        ]);

        let pro = VerifiedPackage::inspect_untested_local(
            &archive,
            "KK3_NS38_NS39_V5.9.zip",
            "ns38",
            Some("NS38"),
            Component::Main,
        )
        .unwrap();
        assert_eq!(pro.payload(), ns38_bytes.as_slice());
        assert_eq!(pro.info().member, "NS38_KK3_PRO_V5.8.bin");
        assert_eq!(pro.info().version, "5.8");

        let max = VerifiedPackage::inspect_untested_local(
            &archive,
            "KK3_NS38_NS39_V5.9.zip",
            "ns39",
            Some("ns39"),
            Component::Main,
        )
        .unwrap();
        assert_eq!(max.payload(), ns39_bytes.as_slice());
        assert_eq!(max.info().member, "NS39_KK3_MAX_V5.9.bin");
        assert_eq!(max.info().version, "5.9");

        // Token boundary keeps NS09 from matching NS09T when both exist.
        let ns09_bytes = synthetic_gen1_main(28 * 1024);
        let kk2t_bytes = synthetic_gen2_main(44 * 1024);
        let ns09_archive = zip_members(&[
            ("NS09_V2.0.bin", &ns09_bytes),
            ("NS09T_V2.0.bin", &kk2t_bytes),
        ]);
        let ns09 = VerifiedPackage::inspect_untested_local(
            &ns09_archive,
            "bundle.zip",
            "kingkong-2-pro",
            Some("NS09"),
            Component::Main,
        )
        .unwrap();
        assert_eq!(ns09.payload(), ns09_bytes.as_slice());

        // Ambiguous / unmatched multi-BIN ZIP lists the discovered .bin members.
        let err = VerifiedPackage::inspect_untested_local(
            &archive,
            "KK3_NS38_NS39_V5.9.zip",
            "ns68",
            Some("NS68"),
            Component::Main,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("NS38_KK3_PRO_V5.8.bin"), "{err}");
        assert!(err.contains("NS39_KK3_MAX_V5.9.bin"), "{err}");
    }

    #[test]
    fn inspect_untested_local_rejects_opaque_exe_only_zip_and_accepts_known_bt_pe() {
        let opaque_zip = zip_member("GuliKit_Updater.exe", b"MZ opaque windows updater");
        let err = VerifiedPackage::inspect_untested_local(
            &opaque_zip,
            "updater.zip",
            "ns68",
            Some("NS68"),
            Component::Main,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains(".exe"), "{err}");
        assert!(err.contains(".bin"), "{err}");

        let bt_err = VerifiedPackage::inspect_untested_local(
            &opaque_zip,
            "updater.zip",
            "ns68",
            Some("NS68"),
            Component::Bluetooth,
        )
        .unwrap_err()
        .to_string();
        assert!(bt_err.contains("opaque Windows .exe"), "{bt_err}");

        // Known BluetoothPeV1 layout inside a local ZIP succeeds for Bluetooth.
        let pe = synthetic_bt_pe(507, 512);
        let bt_zip = zip_member("GuliKit_NS38_NS39_NS59_BT_V5.07.exe", &pe);
        let bt_pkg = VerifiedPackage::inspect_untested_local(
            &bt_zip,
            "GuliKit_NS38_NS39_NS59_BT_V5.07.zip",
            "ns38",
            Some("NS38"),
            Component::Bluetooth,
        )
        .unwrap();
        assert_eq!(bt_pkg.info().version, "5.07");
        assert_eq!(bt_pkg.payload(), &pe[0x4f0..0x4f0 + 512]);
        assert_eq!(bt_pkg.bluetooth_version(), Some(507));
    }

    #[test]
    fn inspect_untested_local_rejects_empty_and_encrypted_or_symlink_members() {
        assert!(
            VerifiedPackage::inspect_untested_local(
                b"",
                "fw.bin",
                "ns38",
                Some("NS38"),
                Component::Main
            )
            .is_err()
        );

        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .add_symlink("link.bin", "target.bin", SimpleFileOptions::default())
            .unwrap();
        let symlink_zip = writer.finish().unwrap().into_inner();
        assert!(matches!(
            VerifiedPackage::inspect_untested_local(
                &symlink_zip,
                "symlink.zip",
                "ns38",
                Some("NS38"),
                Component::Main,
            ),
            Err(PackageError::InvalidMember)
        ));
    }

    #[test]
    fn inspect_untested_local_selects_exact_es_variant_and_rejects_cross_model_bins() {
        let es_base = vec![0x11_u8; 74_656];
        let es_pro = vec![0x22_u8; 75_440];
        let es_max = vec![0x33_u8; 76_640];
        let es_archive = zip_members(&[
            ("ES_V4.6.bin", &es_base),
            ("ES_PRO_V4.6.bin", &es_pro),
            ("ES_MAX_V4.6.bin", &es_max),
        ]);

        for (product_id, expected_member, expected_bytes) in [
            ("es", "ES_V4.6.bin", es_base.as_slice()),
            ("es-pro", "ES_PRO_V4.6.bin", es_pro.as_slice()),
            ("es-max", "ES_MAX_V4.6.bin", es_max.as_slice()),
        ] {
            let pkg = VerifiedPackage::inspect_untested_local(
                &es_archive,
                "GuliKit_ES_V4.6.zip",
                product_id,
                None,
                Component::Main,
            )
            .unwrap();
            assert_eq!(pkg.info().member, expected_member);
            assert_eq!(pkg.payload(), expected_bytes);
            assert_eq!(pkg.info().version, "4.6");
        }

        // Cross-model raw .bin files are immediately refused.
        for (filename, product_id, model_code, component) in [
            (
                "NS39_KK3_MAX_V5.9.bin",
                "ns38",
                Some("NS38"),
                Component::Main,
            ),
            (
                "NS38_KK3_PRO_V5.8.bin",
                "ns39",
                Some("NS39"),
                Component::Main,
            ),
            ("ES_PRO_V4.6.bin", "es", None, Component::Main),
            ("ES_V4.6.bin", "es-pro", None, Component::Main),
            (
                "NS69_NS68_BT_V05.bin",
                "ns69",
                Some("NS69"),
                Component::Main,
            ),
            (
                "NS69_TT-MAX_V7.9.bin",
                "ns69",
                Some("NS69"),
                Component::Bluetooth,
            ),
            (
                "PC05_V2.0.bin",
                "kk3-hyperlink-adapter",
                None,
                Component::Main,
            ),
            (
                "KK3_Hyperlink_Adapter_V1.1.bin",
                "pc05",
                Some("PC05"),
                Component::Main,
            ),
        ] {
            assert!(
                VerifiedPackage::inspect_untested_local(
                    b"payload", filename, product_id, model_code, component,
                )
                .is_err(),
                "expected raw {filename} to be rejected for {product_id} {component:?}"
            );

            let single_zip = zip_member(filename, b"payload");
            assert!(
                VerifiedPackage::inspect_untested_local(
                    &single_zip,
                    "bundle.zip",
                    product_id,
                    model_code,
                    component,
                )
                .is_err(),
                "expected single-member ZIP {filename} to be rejected for {product_id} {component:?}"
            );
        }

        // Cross-model Bluetooth PE ZIP is refused even with a valid PE layout.
        let pe = synthetic_bt_pe(507, 512);
        let kk3_bt_zip = zip_member("GuliKit_NS38_NS39_NS59_BT_V5.07.exe", &pe);
        assert!(
            VerifiedPackage::inspect_untested_local(
                &kk3_bt_zip,
                "GuliKit_NS38_NS39_NS59_BT_V5.07.zip",
                "ns37",
                Some("NS37"),
                Component::Bluetooth,
            )
            .is_err()
        );
    }

    #[test]
    fn bluetooth_pe_auto_v1_supports_all_three_signatures_and_rejects_mismatches() {
        for (product_slug, version_str, version_u16, member, sig) in [
            (
                "kk3-pro",
                "5.07",
                507_u16,
                "GuliKit_NS38_NS39_NS59_BT_V5.07.exe",
                crate::version::BT_SIGNATURE,
            ),
            (
                "elves-2-pro",
                "5.07",
                507_u16,
                "GuliKit_NS38_NS39_NS59_BT_V5.07.exe",
                crate::version::BT_SIGNATURE,
            ),
            (
                "kk3-ns37",
                "3.23",
                323_u16,
                "GuliKit_KK3_NS37_BT_V3.23.exe",
                crate::version::BT_SIGNATURE_NS37,
            ),
            (
                "kk2t",
                "6.06",
                606_u16,
                "KK2T_NS09T_BT_V6.06.exe",
                crate::version::BT_SIGNATURE_NS09T,
            ),
            (
                "kingkong2",
                "1.19",
                119_u16,
                "GuliKit_KingKong2_NS08_NS09_V1.19.exe",
                crate::version::BT_SIGNATURE,
            ),
        ] {
            let exe = synthetic_bt_pe_with_sig(&sig, version_u16, 1024, true);
            let archive_name = member.replace(".exe", ".zip");
            let archive = zip_member(member, &exe);
            let selection = ArchiveSelection::try_from(ArchiveSelectionData {
                archive_revision: "0123456789abcdef0123456789abcdef01234567".into(),
                path: format!("/{product_slug}/bluetooth/v{version_str}/{archive_name}"),
                product_id: Some(product_slug.into()),
                component: Component::Bluetooth,
                version: version_str.into(),
                archive: archive_name,
                archive_size: archive.len() as u64,
                archive_sha256: hex::encode(Sha256::digest(&archive)),
                firmware_member: member.into(),
                member_size: exe.len() as u64,
                member_sha256: hex::encode(Sha256::digest(&exe)),
                payload_size: 0,
                payload_sha256: String::new(),
                source_url: "https://www.gulikit.com/newsinfo/915900.html".into(),
                parser: ArchiveParserKind::BluetoothPeAutoV1,
                bt_signature: Some(sig),
            })
            .unwrap();
            let pkg = VerifiedPackage::inspect_selected(&archive, &selection).unwrap();
            assert_eq!(pkg.bluetooth_signature(), Some(sig));
            assert_eq!(pkg.bluetooth_version(), Some(version_u16));
            assert_eq!(pkg.payload().len(), 1024);
            assert!(pkg.payload().starts_with(b"FOT\0"));
            assert!(pkg.info().matches_archive_selection(&selection));

            // Round-trip selection JSON preserves bt_signature.
            let encoded = serde_json::to_value(&selection).unwrap();
            let decoded: ArchiveSelection = serde_json::from_value(encoded).unwrap();
            assert_eq!(decoded, selection);
        }
    }

    #[test]
    fn bluetooth_pe_auto_v1_rejects_bad_signature_or_missing_fot_and_loads_local_exe() {
        let bad_sig_exe = synthetic_bt_pe_with_sig(&crate::version::BT_SIGNATURE, 323, 512, true);
        let bad_sig_zip = zip_member("GuliKit_KK3_NS37_BT_V3.23.exe", &bad_sig_exe);
        let ns37_sel = ArchiveSelection::try_from(ArchiveSelectionData {
            archive_revision: "0123456789abcdef0123456789abcdef01234567".into(),
            path: "/kk3-ns37/bluetooth/v3.23/GuliKit_KK3_NS37_BT_V3.23.zip".into(),
            product_id: Some("kk3-ns37".into()),
            component: Component::Bluetooth,
            version: "3.23".into(),
            archive: "GuliKit_KK3_NS37_BT_V3.23.zip".into(),
            archive_size: bad_sig_zip.len() as u64,
            archive_sha256: hex::encode(Sha256::digest(&bad_sig_zip)),
            firmware_member: "GuliKit_KK3_NS37_BT_V3.23.exe".into(),
            member_size: bad_sig_exe.len() as u64,
            member_sha256: hex::encode(Sha256::digest(&bad_sig_exe)),
            payload_size: 0,
            payload_sha256: String::new(),
            source_url: "https://www.gulikit.com/newsinfo/915900.html".into(),
            parser: ArchiveParserKind::BluetoothPeAutoV1,
            bt_signature: Some(crate::version::BT_SIGNATURE_NS37),
        })
        .unwrap();
        assert!(VerifiedPackage::inspect_selected(&bad_sig_zip, &ns37_sel).is_err());

        let no_fot_exe =
            synthetic_bt_pe_with_sig(&crate::version::BT_SIGNATURE_NS37, 323, 512, false);
        let no_fot_zip = zip_member("GuliKit_KK3_NS37_BT_V3.23.exe", &no_fot_exe);
        let no_fot_sel = ArchiveSelection::try_from(ArchiveSelectionData {
            archive_size: no_fot_zip.len() as u64,
            archive_sha256: hex::encode(Sha256::digest(&no_fot_zip)),
            member_size: no_fot_exe.len() as u64,
            member_sha256: hex::encode(Sha256::digest(&no_fot_exe)),
            ..ns37_sel.data().clone()
        })
        .unwrap();
        assert!(VerifiedPackage::inspect_selected(&no_fot_zip, &no_fot_sel).is_err());

        // Local .exe files work with per-product signatures.
        let kk2t_exe =
            synthetic_bt_pe_with_sig(&crate::version::BT_SIGNATURE_NS09T, 606, 512, true);
        let local_kk2t = VerifiedPackage::inspect_untested_local(
            &kk2t_exe,
            "KK2T_NS09T_BT_V6.06.exe",
            "ns09t",
            Some("NS09T"),
            Component::Bluetooth,
        )
        .unwrap();
        assert_eq!(local_kk2t.info().version, "6.06");
        assert_eq!(
            local_kk2t.bluetooth_signature(),
            Some(crate::version::BT_SIGNATURE_NS09T)
        );
    }

    #[test]
    fn binary_structural_validation_accepts_valid_families_and_rejects_cross_family() {
        let ns35 = synthetic_ns35();
        let ns36 = synthetic_ns36();
        let pc05 = synthetic_pc05(88_392);
        let dg3 = synthetic_dg3(134_744);
        let gen1 = synthetic_gen1_main(28_016);
        let gen2 = synthetic_gen2_main(51_500);
        let ns58 = synthetic_ns58_main(51_188);
        let tt = vec![0x5a_u8; 53_232];
        let es = vec![0x5a_u8; 74_656];

        assert!(validate_binary_structure("ns35", Component::Main, &ns35).is_ok());
        assert!(validate_binary_structure("switch-2-dock-ns35", Component::Main, &ns35).is_ok());
        assert!(validate_binary_structure("ns36", Component::Main, &ns36).is_ok());
        assert!(validate_binary_structure("goku-2", Component::Main, &ns36).is_ok());
        assert!(validate_binary_structure("pc05", Component::Main, &pc05).is_ok());
        assert!(validate_binary_structure("hyperlink-2-pc05", Component::Main, &pc05).is_ok());
        assert!(validate_binary_structure("kk3-hyperlink-adapter", Component::Main, &dg3).is_ok());
        for id in ["kingkong-2", "kingkong-2-pro", "zen-pro", "ns18", "ns19"] {
            assert!(
                validate_binary_structure(id, Component::Main, &gen1).is_ok(),
                "{id}"
            );
        }
        for id in ["ns39", "ns38", "ns09t", "ns59", "kk3-max", "kk3-pro"] {
            assert!(
                validate_binary_structure(id, Component::Main, &gen2).is_ok(),
                "{id}"
            );
        }
        assert!(validate_binary_structure("ns58", Component::Main, &ns58).is_ok());
        assert!(validate_binary_structure("elves-2", Component::Main, &ns58).is_ok());
        assert!(validate_binary_structure("ns68", Component::Main, &tt).is_ok());
        assert!(validate_binary_structure("ns69", Component::Bluetooth, &tt).is_ok());
        assert!(validate_binary_structure("es", Component::Main, &es).is_ok());
        assert!(validate_binary_structure("es-pro", Component::Main, &es).is_ok());
        assert!(validate_binary_structure("es-max", Component::Main, &es).is_ok());

        // Cross-family rejections.
        assert!(validate_binary_structure("pc05", Component::Main, &dg3).is_err());
        assert!(validate_binary_structure("pc05", Component::Main, &ns36).is_err());
        assert!(
            validate_binary_structure("kk3-hyperlink-adapter", Component::Main, &pc05).is_err()
        );
        assert!(
            validate_binary_structure("kk3-hyperlink-adapter", Component::Main, &ns36).is_err()
        );
        assert!(validate_binary_structure("ns36", Component::Main, &pc05).is_err());
        assert!(validate_binary_structure("ns35", Component::Main, &ns36).is_err());
        assert!(validate_binary_structure("ns39", Component::Main, &gen1).is_err());
        assert!(validate_binary_structure("ns39", Component::Main, &ns58).is_err());
        assert!(validate_binary_structure("kingkong-2", Component::Main, &gen2).is_err());
        assert!(validate_binary_structure("ns58", Component::Main, &gen2).is_err());
        assert!(validate_binary_structure("ns58", Component::Main, &gen1).is_err());

        // Corrupted NS35 trailer, NS36 padding, and misaligned TT/ES fail.
        let mut bad_ns35 = ns35;
        bad_ns35[crate::ns35::FULL_IMAGE_SIZE - 1] ^= 1;
        assert!(validate_binary_structure("ns35", Component::Main, &bad_ns35).is_err());

        let mut bad_ns36 = ns36;
        bad_ns36[0x100] = 0x00;
        assert!(validate_binary_structure("ns36", Component::Main, &bad_ns36).is_err());

        assert!(validate_binary_structure("ns68", Component::Main, &vec![0; 53_233]).is_err());
        assert!(validate_binary_structure("es", Component::Main, &vec![0; 1024]).is_err());
    }
}
