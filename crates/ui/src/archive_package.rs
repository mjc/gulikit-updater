//! Bridge from measured archive records to the bounded package parsers.

use gulikit_archive::{AuthorizedArchive, FirmwareMemberKind, ReleaseRecord};
use gulikit_core::package::{
    ArchiveParserKind, ArchiveSelection, ArchiveSelectionData, Component, PackageInfo,
    VerifiedPackage,
};

/// Result of inspecting a downloaded archive record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DownloadInspection {
    /// The exact selected record and archive bytes passed a bounded package parser.
    Supported(PackageInfo),
    /// The record is valid and cached, but uses an opaque updater format with no parser.
    ArchivedOnly,
}

/// Convert an eligible KK3 or raw-BIN record from one immutable revision into a checked selection.
///
/// # Errors
/// Rejects malformed metadata that cannot form a safe, bounded parser selection.
pub fn selection_for_record(
    revision: &str,
    record: &ReleaseRecord,
) -> Result<Option<ArchiveSelection>, String> {
    let metadata = record.metadata();
    let component = match record.component() {
        gulikit_archive::Component::Base => Component::Main,
        gulikit_archive::Component::Bluetooth => Component::Bluetooth,
    };
    let (product_id, parser) = match metadata.member_kind {
        FirmwareMemberKind::Kk3 => {
            if metadata.product != "kk3-max" {
                return Ok(None);
            }
            let parser = match component {
                Component::Main => ArchiveParserKind::MainBinV1,
                Component::Bluetooth => ArchiveParserKind::BluetoothPeV1,
            };
            (None, parser)
        }
        FirmwareMemberKind::RawBinary => {
            (Some(metadata.product.clone()), ArchiveParserKind::RawBinV1)
        }
        FirmwareMemberKind::OpaqueUpdaterExe => return Ok(None),
    };
    let Some(payload) = record.payload() else {
        return Err("archive record has no measured payload metadata".into());
    };
    ArchiveSelection::try_from(ArchiveSelectionData {
        archive_revision: revision.to_owned(),
        path: record.path().to_owned(),
        product_id,
        component,
        version: record.version().to_owned(),
        archive: record.filename().to_owned(),
        archive_size: record.size(),
        archive_sha256: record.sha256().to_owned(),
        firmware_member: metadata.firmware_member.clone(),
        member_size: record.firmware_file().size,
        member_sha256: record.firmware_file().sha256.clone(),
        payload_size: payload.size,
        payload_sha256: payload.sha256.clone(),
        source_url: metadata.source_url.clone(),
        parser,
    })
    .map(Some)
    .map_err(|error| error.to_string())
}

/// Verify a download admitted by the archive client, then parse supported package formats.
///
/// # Errors
/// Returns an error for unreadable files, archive/record mismatches, parser failures,
/// or malformed selection metadata.
pub fn inspect_download(archive: &AuthorizedArchive) -> Result<DownloadInspection, String> {
    let bytes = gulikit_archive::read_verified_archive(archive.path(), archive.record())
        .map_err(|error| error.to_string())?;
    let Some(selection) = selection_for_record(archive.revision(), archive.record())? else {
        return Ok(DownloadInspection::ArchivedOnly);
    };
    inspect_selected(&bytes, &selection)
}

fn inspect_selected(
    bytes: &[u8],
    selection: &ArchiveSelection,
) -> Result<DownloadInspection, String> {
    let package =
        VerifiedPackage::inspect_selected(bytes, selection).map_err(|error| error.to_string())?;
    if !package.info().matches_archive_selection(selection) {
        return Err("parsed package does not match the selected archive record".into());
    }
    Ok(DownloadInspection::Supported(package.info().clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use gulikit_archive::{Component as ArchiveComponent, ReleaseMetadata};

    const REVISION: &str = "0123456789abcdef0123456789abcdef01234567";

    fn crc32(bytes: &[u8]) -> u32 {
        let mut crc = u32::MAX;
        for &byte in bytes {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = u32::wrapping_neg(crc & 1);
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn zip_with_member(member: &str, data: &[u8]) -> Vec<u8> {
        let name = member.as_bytes();
        let crc = crc32(data);
        let len = u32::try_from(data.len()).unwrap();
        let name_len = u16::try_from(name.len()).unwrap();
        let mut out = Vec::new();
        // Local file header
        out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0_u16.to_le_bytes()); // flags
        out.extend_from_slice(&0_u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0_u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0_u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes()); // compressed size
        out.extend_from_slice(&len.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        out.extend_from_slice(name);
        out.extend_from_slice(data);
        // Central directory header
        let cd_offset = u32::try_from(out.len()).unwrap();
        out.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
        out.extend_from_slice(&20_u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0_u16.to_le_bytes()); // flags
        out.extend_from_slice(&0_u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0_u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0_u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0_u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0_u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0_u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0_u32.to_le_bytes()); // external attrs
        out.extend_from_slice(&0_u32.to_le_bytes()); // local header offset
        out.extend_from_slice(name);
        let cd_size = u32::try_from(out.len()).unwrap() - cd_offset;
        // End of central directory record
        out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0_u16.to_le_bytes()); // disk with cd
        out.extend_from_slice(&1_u16.to_le_bytes()); // entries on disk
        out.extend_from_slice(&1_u16.to_le_bytes()); // total entries
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0_u16.to_le_bytes()); // comment len
        out
    }

    fn measured_record(
        product: &str,
        member_kind: FirmwareMemberKind,
        component: ArchiveComponent,
        version: &str,
        filename: &str,
        member: &str,
        payload: &[u8],
    ) -> (Vec<u8>, ReleaseRecord) {
        let archive = zip_with_member(member, payload);
        let optional_payload = match member_kind {
            FirmwareMemberKind::OpaqueUpdaterExe => None,
            FirmwareMemberKind::Kk3 | FirmwareMemberKind::RawBinary => Some(payload),
        };
        let record = ReleaseRecord::measure_optional(
            ReleaseMetadata {
                product: product.to_owned(),
                member_kind,
                component,
                version: version.to_owned(),
                filename: filename.to_owned(),
                source_url: "https://www.gulikit.com/newsinfo/887152.html".to_owned(),
                released_at: None,
                retrieved_at: None,
                retrieved_from: None,
                changelog: None,
                changelog_source_url: None,
                firmware_member: member.to_owned(),
                published_hashes: Vec::new(),
            },
            &archive,
            payload,
            optional_payload,
        )
        .unwrap();
        (archive, record)
    }

    #[test]
    fn raw_binary_records_for_any_product_are_admitted_and_verified() {
        for (product, component, version, filename, member) in [
            (
                "kk3-pro",
                ArchiveComponent::Base,
                "5.8",
                "KK3_NS38_NS39_V5.8.zip",
                "NS38_KK3_PRO_V5.8.bin",
            ),
            (
                "hyperlink-2-pc05",
                ArchiveComponent::Base,
                "2.0",
                "Hyperlink2_PC05_V2.0.zip",
                "nested/PC05_V2.0.BIN",
            ),
            (
                "tt-max",
                ArchiveComponent::Bluetooth,
                "00.00.7E.10",
                "TT_Max_BT_V00.00.7E.10.zip",
                "NS69_BT.bin",
            ),
        ] {
            let payload = b"measured raw bin payload";
            let (archive, record) = measured_record(
                product,
                FirmwareMemberKind::RawBinary,
                component,
                version,
                filename,
                member,
                payload,
            );
            let selection = selection_for_record(REVISION, &record)
                .unwrap()
                .expect("raw binary record must be admitted");
            assert_eq!(selection.data().parser, ArchiveParserKind::RawBinV1);
            assert_eq!(selection.data().product_id.as_deref(), Some(product));
            let DownloadInspection::Supported(info) =
                inspect_selected(&archive, &selection).unwrap()
            else {
                panic!("raw binary record should inspect as Supported: {product}");
            };
            assert_eq!(info.product_id.as_deref(), Some(product));
            assert_eq!(info.version, version);
            assert!(info.matches_archive_selection(&selection));
        }
    }

    #[test]
    fn kk3_max_keeps_legacy_parser_without_product_id_and_opaque_exe_is_archived_only() {
        let (kk3_archive, kk3_record) = measured_record(
            "kk3-max",
            FirmwareMemberKind::Kk3,
            ArchiveComponent::Base,
            "5.9",
            "KK3_NS38_NS39_V5.9.zip",
            "NS39_KK3_MAX_V5.9.bin",
            b"kk3 max payload",
        );
        let selection = selection_for_record(REVISION, &kk3_record)
            .unwrap()
            .expect("kk3-max record must be admitted");
        assert_eq!(selection.data().parser, ArchiveParserKind::MainBinV1);
        assert_eq!(selection.data().product_id, None);
        let DownloadInspection::Supported(info) =
            inspect_selected(&kk3_archive, &selection).unwrap()
        else {
            panic!("kk3-max record should inspect as Supported");
        };
        assert_eq!(info.product_id, None);
        assert!(info.matches_archive_selection(&selection));

        let (_, opaque_record) = measured_record(
            "tt-max",
            FirmwareMemberKind::OpaqueUpdaterExe,
            ArchiveComponent::Base,
            "1.0",
            "TT_Max_Updater_V1.0.zip",
            "updater.exe",
            b"opaque exe bytes",
        );
        assert!(
            selection_for_record(REVISION, &opaque_record)
                .unwrap()
                .is_none()
        );
    }

    /// Check format parsing against an externally supplied pinned firmware corpus.
    /// Catalog authentication is exercised separately by the archive client tests.
    #[test]
    #[ignore = "requires the pinned firmware index and all original archives in the ignored cache"]
    fn pinned_firmware_corpus_parses_supported_kk3_and_raw_binary_formats() {
        let directory = std::env::var_os("GULIKIT_ARCHIVE_TEST_DIR")
            .map(std::path::PathBuf::from)
            .expect("set GULIKIT_ARCHIVE_TEST_DIR");
        let index_path = std::env::var_os("GULIKIT_ARCHIVE_TEST_INDEX")
            .map(std::path::PathBuf::from)
            .expect("set GULIKIT_ARCHIVE_TEST_INDEX");
        let revision = std::env::var("GULIKIT_ARCHIVE_TEST_REVISION")
            .expect("set GULIKIT_ARCHIVE_TEST_REVISION to the pinned archive commit");
        let index = gulikit_archive::FirmwareIndex::parse(
            &std::fs::read(index_path).expect("read pinned firmware index"),
        )
        .expect("parse pinned firmware index");
        let mut kk3 = 0;
        let mut raw_bin = 0;
        let mut opaque_exe = 0;

        for record in index.releases() {
            let is_kk3 = record.metadata().product == "kk3-max"
                && record.metadata().member_kind == FirmwareMemberKind::Kk3;
            let is_raw = record.metadata().member_kind == FirmwareMemberKind::RawBinary;
            if !is_kk3 && !is_raw {
                opaque_exe += 1;
                assert!(
                    selection_for_record(&revision, record)
                        .expect("classify unsupported format")
                        .is_none(),
                    "unsupported record was admitted: {}",
                    record.path()
                );
                continue;
            }
            let filename = format!(
                "{}-{}-{}",
                record.component(),
                record.version(),
                record.filename()
            );
            let path = directory.join(filename);
            assert!(path.is_file(), "missing pinned archive {}", path.display());
            let bytes = gulikit_archive::read_verified_archive(&path, record)
                .unwrap_or_else(|error| panic!("{}: {error}", record.path()));
            let selection = selection_for_record(&revision, record)
                .unwrap_or_else(|error| panic!("{}: {error}", record.path()))
                .expect("eligible release has a parser selection");
            let inspected = inspect_selected(&bytes, &selection)
                .unwrap_or_else(|error| panic!("{}: {error}", record.path()));
            if is_kk3 {
                kk3 += 1;
            } else {
                raw_bin += 1;
            }
            let DownloadInspection::Supported(info) = inspected else {
                panic!("eligible record was not admitted: {}", record.path());
            };
            let selection = info.archive_selection.as_ref().expect("selection recipe");
            assert_eq!(selection.data().archive_revision, revision);
            assert_eq!(selection.data().path, record.path());
            assert!(info.matches_archive_selection(selection));
        }
        assert_eq!(kk3, 45, "expected every pinned KK3 release to be parsed");
        assert_eq!(
            raw_bin + opaque_exe,
            29,
            "non-KK3 records are partitioned into RawBinary and OpaqueUpdaterExe"
        );
    }
}
