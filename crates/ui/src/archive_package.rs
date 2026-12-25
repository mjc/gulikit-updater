//! Bridge from measured archive records to the bounded package parsers.

use gulikit_archive::{AuthorizedArchive, FirmwareMemberKind, ReleaseRecord};
use gulikit_core::{
    identity::DeviceCatalog,
    package::{
        ArchiveParserKind, ArchiveSelection, ArchiveSelectionData, Component, PackageInfo,
        VerifiedPackage,
    },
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
    let (product_id, parser, bt_signature, payload_size, payload_sha256) =
        match metadata.member_kind {
            FirmwareMemberKind::Kk3 => {
                if metadata.product != "kk3-max" {
                    return Ok(None);
                }
                let parser = match component {
                    Component::Main => ArchiveParserKind::MainBinV1,
                    Component::Bluetooth => ArchiveParserKind::BluetoothPeV1,
                };
                let Some(payload) = record.payload() else {
                    return Err("archive record has no measured payload metadata".into());
                };
                (None, parser, None, payload.size, payload.sha256.clone())
            }
            FirmwareMemberKind::RawBinary => {
                let Some(payload) = record.payload() else {
                    return Err("archive record has no measured payload metadata".into());
                };
                (
                    Some(metadata.product.clone()),
                    ArchiveParserKind::RawBinV1,
                    None,
                    payload.size,
                    payload.sha256.clone(),
                )
            }
            FirmwareMemberKind::OpaqueUpdaterExe => {
                if component != Component::Bluetooth {
                    return Ok(None);
                }
                let Some(product) = DeviceCatalog::shared().get_by_archive_slug(&metadata.product)
                else {
                    return Ok(None);
                };
                let Some(spec) = product
                    .components
                    .iter()
                    .find(|spec| spec.component == gulikit_core::profile::ComponentKind::Bluetooth)
                else {
                    return Ok(None);
                };
                let Some(sig) = spec.bt_signature else {
                    return Ok(None);
                };
                (
                    Some(metadata.product.clone()),
                    ArchiveParserKind::BluetoothPeAutoV1,
                    Some(sig),
                    0,
                    String::new(),
                )
            }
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
        payload_size,
        payload_sha256,
        source_url: metadata.source_url.clone(),
        parser,
        bt_signature,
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

    fn synthetic_gen2_main(size: usize) -> Vec<u8> {
        const T_ROWS: [u32; 32] = [
            0x73d0_5000,
            0x8df7_5000,
            0x0b65_5000,
            0xf7d0_5000,
            0x7800_0000,
            0x8c83_5000,
            0x9cd3_5000,
            0x1be5_5000,
            0x4627_0000,
            0x0a44_5000,
            0x6523_5000,
            0x56a7_0000,
            0x9f80_5000,
            0x0410_0000,
            0x2c10_0000,
            0x9d23_5000,
            0x54d5_0000,
            0x3e77_0000,
            0x2221_5000,
            0xacd5_0000,
            0xe127_5000,
            0x1b65_5000,
            0x6036_5000,
            0xa644_5000,
            0x3ab6_0000,
            0x9b55_5000,
            0x29a0_0000,
            0xbed3_0000,
            0x36a1_5000,
            0x1d23_5000,
            0x4f94_5000,
            0x55a4_0000,
        ];
        let mut u = vec![0_u32; size / 4];
        u[0] = 0xeb01_abfc;
        u[1] = 0xe5e7_7015;
        let mut out = Vec::with_capacity(size);
        let mut prev = 0_u32;
        for (i, &word) in u.iter().enumerate() {
            let mixed = if i == 0 {
                word
            } else {
                let mut t = 0_u32;
                for (j, &row) in T_ROWS.iter().enumerate() {
                    if (prev & row).count_ones() & 1 != 0 {
                        t |= 1 << j;
                    }
                }
                word ^ t
            };
            out.extend_from_slice(&mixed.to_le_bytes());
            prev = mixed;
        }
        out
    }

    fn synthetic_pc05(size: usize) -> Vec<u8> {
        let mut buf = vec![0_u8; size];
        buf[0..4].copy_from_slice(&0x2000_0000_u32.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0000_0231_u32.to_le_bytes());
        buf[0x40..0x44].copy_from_slice(&0x0001_0a81_u32.to_le_bytes());
        buf[0x100..0x100 + 12].copy_from_slice(b"GuliKit PC05");
        buf
    }

    fn synthetic_bt_pe(sig: &[u8; 16], version: u16, size: usize) -> Vec<u8> {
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
        bytes[0x4f0..0x4f4].copy_from_slice(b"FOT\0");
        bytes
    }

    #[test]
    fn raw_binary_records_for_any_product_are_admitted_and_verified() {
        let kk3_pro_payload = synthetic_gen2_main(48 * 1024);
        let pc05_payload = synthetic_pc05(40 * 1024);
        let tt_payload = vec![0x5a_u8; 32 * 1024];
        for (product, component, version, filename, member, payload) in [
            (
                "kk3-pro",
                ArchiveComponent::Base,
                "5.8",
                "KK3_NS38_NS39_V5.8.zip",
                "NS38_KK3_PRO_V5.8.bin",
                kk3_pro_payload.as_slice(),
            ),
            (
                "hyperlink-2-pc05",
                ArchiveComponent::Base,
                "2.0",
                "Hyperlink2_PC05_V2.0.zip",
                "nested/PC05_V2.0.BIN",
                pc05_payload.as_slice(),
            ),
            (
                "tt-max",
                ArchiveComponent::Bluetooth,
                "00.00.7E.10",
                "TT_Max_BT_V00.00.7E.10.zip",
                "NS69_BT.bin",
                tt_payload.as_slice(),
            ),
        ] {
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

    #[test]
    fn all_bluetooth_exe_archive_families_are_admitted_and_verified() {
        for (product, version, version_u16, filename, member, expected_sig) in [
            (
                "kk3-pro",
                "5.07",
                507_u16,
                "GuliKit_NS38_NS39_NS59_BT_V5.07.zip",
                "GuliKit_NS38_NS39_NS59_BT_V5.07.exe",
                gulikit_core::version::BT_SIGNATURE,
            ),
            (
                "elves-2-pro",
                "5.07",
                507_u16,
                "GuliKit_NS38_NS39_NS59_BT_V5.07.zip",
                "GuliKit_NS38_NS39_NS59_BT_V5.07.exe",
                gulikit_core::version::BT_SIGNATURE,
            ),
            (
                "kk3-ns37",
                "3.23",
                323_u16,
                "GuliKit_KK3_NS37_BT_V3.23.zip",
                "GuliKit_KK3_NS37_BT_V3.23.exe",
                gulikit_core::version::BT_SIGNATURE_NS37,
            ),
            (
                "kk2t",
                "6.06",
                606_u16,
                "KK2T_NS09T_BT_V6.06.zip",
                "KK2T_NS09T_BT_V6.06.exe",
                gulikit_core::version::BT_SIGNATURE_NS09T,
            ),
            (
                "kingkong2",
                "1.19",
                119_u16,
                "GuliKit_KingKong2_NS08_NS09_V1.19.zip",
                "GuliKit_KingKong2_NS08_NS09_V1.19.exe",
                gulikit_core::version::BT_SIGNATURE,
            ),
            (
                "kingkong2-pro",
                "1.19",
                119_u16,
                "GuliKit_KingKong2_NS08_NS09_V1.19.zip",
                "GuliKit_KingKong2_NS08_NS09_V1.19.exe",
                gulikit_core::version::BT_SIGNATURE,
            ),
            (
                "zen-pro",
                "1.19",
                119_u16,
                "GuliKit_KingKong2_NS08_NS09_V1.19.zip",
                "GuliKit_KingKong2_NS08_NS09_V1.19.exe",
                gulikit_core::version::BT_SIGNATURE,
            ),
        ] {
            let pe = synthetic_bt_pe(&expected_sig, version_u16, 1024);
            let (archive, record) = measured_record(
                product,
                FirmwareMemberKind::OpaqueUpdaterExe,
                ArchiveComponent::Bluetooth,
                version,
                filename,
                member,
                &pe,
            );
            let selection = selection_for_record(REVISION, &record)
                .unwrap()
                .unwrap_or_else(|| panic!("{product} BT exe must be admitted"));
            assert_eq!(
                selection.data().parser,
                ArchiveParserKind::BluetoothPeAutoV1
            );
            assert_eq!(selection.data().bt_signature, Some(expected_sig));
            let DownloadInspection::Supported(info) =
                inspect_selected(&archive, &selection).unwrap()
            else {
                panic!("{product} BT exe should inspect as Supported");
            };
            assert_eq!(info.product_id.as_deref(), Some(product));
            assert_eq!(info.version, version);
            assert_eq!(info.payload_size, 1024);
            assert!(info.matches_archive_selection(&selection));
        }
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
        let mut bt_exe = 0;

        for record in index.releases() {
            let is_kk3 = record.metadata().product == "kk3-max"
                && record.metadata().member_kind == FirmwareMemberKind::Kk3;
            let is_raw = record.metadata().member_kind == FirmwareMemberKind::RawBinary;
            let is_bt_exe = record.metadata().member_kind == FirmwareMemberKind::OpaqueUpdaterExe
                && record.component() == ArchiveComponent::Bluetooth;
            if !is_kk3 && !is_raw && !is_bt_exe {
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
            } else if is_raw {
                raw_bin += 1;
            } else {
                bt_exe += 1;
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
            raw_bin + bt_exe,
            29,
            "non-KK3 records are partitioned into RawBinary and BluetoothPeAutoV1"
        );
    }
}
