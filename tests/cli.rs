use assert_cmd::Command;
use serde_json::Value;

#[cfg(target_os = "macos")]
#[test]
fn helper_rejects_extra_arguments_before_service_startup() {
    let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args([
            gulikit_platform::macos_helper::HELPER_ARGUMENT,
            "unexpected-argument",
        ])
        .assert()
        .code(2);
    assert_eq!(result.get_output().stdout, [] as [u8; 0]);
    assert!(
        String::from_utf8_lossy(&result.get_output().stderr)
            .contains("accepts no additional arguments")
    );
}

#[test]
fn lists_reviewed_firmware_without_touching_devices() {
    let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args(["packages", "--json"])
        .assert()
        .success();
    let output: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(output["schema_version"], 1);
    assert_eq!(output["packages"][0]["model"], "kk3-max");
    assert_eq!(output["packages"][0]["component"], "main");
    assert_eq!(output["packages"][1]["version"], "5.07");
}

#[test]
fn rejects_an_unknown_model_instead_of_accepting_a_filename() {
    Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args([
            "package",
            "inspect",
            "anything.zip",
            "--model",
            "kk3-pro",
            "--component",
            "main",
        ])
        .assert()
        .code(2);
}

#[test]
fn malformed_package_is_a_structured_error_with_empty_stdout() {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), b"not firmware").unwrap();
    let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args(["package", "inspect"])
        .arg(file.path())
        .args(["--model", "kk3-max", "--component", "main", "--json"])
        .assert()
        .code(3);
    assert_eq!(result.get_output().stdout, [] as [u8; 0]);
    let error: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
    assert_eq!(error["schema_version"], 1);
    assert_eq!(error["error"]["kind"], "package_rejected");
}

#[test]
fn update_requires_physical_confirmation_and_rejects_bad_package_before_io() {
    Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .arg("update")
        .assert()
        .code(2);
    let dir = tempfile::tempdir().unwrap();
    let archive = dir.path().join("bad.zip");
    std::fs::write(&archive, b"bad").unwrap();
    let record = dir.path().join("attempt.jsonl");
    let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .arg("update")
        .arg(&archive)
        .args([
            "--model",
            "kk3-max",
            "--component",
            "main",
            "--confirm-ns39",
            "--json",
            "--record",
        ])
        .arg(&record)
        .assert()
        .code(3);
    assert_eq!(result.get_output().stdout, [] as [u8; 0]);
    assert!(!record.exists());
    let error: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
    assert_eq!(error["error"]["kind"], "package_rejected");
}

#[test]
fn native_commands_describe_assisted_identity_and_restart_association() {
    for command in [
        "devices", "identify", "catalog", "probe", "update", "verify",
    ] {
        Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
            .args([command, "--help"])
            .assert()
            .success();
    }
    Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args(["probe", "--component", "main"])
        .assert()
        .code(2);
}

#[test]
fn missing_file_and_directory_have_io_exit_codes_and_no_stdout() {
    let directory = tempfile::tempdir().unwrap();
    for path in [
        directory.path().to_owned(),
        directory.path().join("missing.zip"),
    ] {
        let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
            .args(["package", "inspect"])
            .arg(path)
            .args(["--model", "kk3-max", "--component", "main", "--json"])
            .assert()
            .code(4);
        assert_eq!(result.get_output().stdout, [] as [u8; 0]);
        let error: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
        assert_eq!(error["error"]["kind"], "package_io");
    }
}

#[test]
fn supports_human_catalog_and_rejects_an_unknown_component() {
    let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .arg("packages")
        .assert()
        .success();
    let text = std::str::from_utf8(&result.get_output().stdout).unwrap();
    assert!(text.contains("kk3-max main 5.9"));
    assert!(text.contains("kk3-max bluetooth 5.07"));
    Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args([
            "package",
            "inspect",
            "anything.zip",
            "--model",
            "kk3-max",
            "--component",
            "receiver",
        ])
        .assert()
        .code(2);
}

#[cfg(target_os = "macos")]
#[test]
fn verification_refuses_symlinks_and_fifos_before_device_access() {
    let directory = tempfile::tempdir().unwrap();
    let original = directory.path().join("original.jsonl");
    std::fs::write(&original, b"{}\n").unwrap();
    let symlink = directory.path().join("link.jsonl");
    std::os::unix::fs::symlink(&original, &symlink).unwrap();
    let fifo = directory.path().join("fifo.jsonl");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    for path in [symlink, fifo] {
        let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
            .timeout(std::time::Duration::from_secs(2))
            .arg("verify")
            .arg(path)
            .arg("--record")
            .arg(directory.path().join("verification.jsonl"))
            .args(["--confirm-ns39", "--confirm-same-controller", "--json"])
            .assert()
            .code(4);
        let error: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
        assert!(error.to_string().contains("regular file"), "{error}");
    }
    assert_eq!(std::fs::read(original).unwrap(), b"{}\n");
}

#[test]
fn downgrade_opt_in_never_bypasses_package_validation() {
    let directory = tempfile::tempdir().unwrap();
    let archive = directory.path().join("invalid.zip");
    let record = directory.path().join("attempt.jsonl");
    std::fs::write(&archive, b"not firmware").unwrap();
    Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .arg("update")
        .arg(archive)
        .args([
            "--model",
            "kk3-max",
            "--component",
            "main",
            "--confirm-ns39",
            "--allow-downgrade",
            "--record",
        ])
        .arg(&record)
        .assert()
        .code(3);
    assert!(!record.exists());
}

#[test]
fn catalog_json_lists_all_products_with_ns39_only_supported() {
    let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args(["catalog", "--json"])
        .assert()
        .success();
    let output: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(output["schema_version"], 1);
    let products = output["products"].as_array().unwrap();
    assert_eq!(products.len(), 22);
    let supported: Vec<&str> = products
        .iter()
        .filter(|product| product["flash_support"] == "supported")
        .map(|product| product["id"].as_str().unwrap())
        .collect();
    assert_eq!(supported, ["ns39"]);
}

#[test]
fn catalog_category_dock_json_returns_only_ns35() {
    let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args(["catalog", "--category", "dock", "--json"])
        .assert()
        .success();
    let output: Value = serde_json::from_slice(&result.get_output().stdout).unwrap();
    assert_eq!(output["schema_version"], 1);
    let products = output["products"].as_array().unwrap();
    assert_eq!(products.len(), 1);
    assert_eq!(products[0]["id"], "ns35");
    assert_eq!(products[0]["category"], "dock");
    assert_eq!(products[0]["flash_support"], "unsupported");
}

#[test]
fn catalog_product_pc05_prints_human_summary_and_instructions() {
    for arg in ["pc05", "PC05"] {
        let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
            .args(["catalog", "--product", arg])
            .assert()
            .success();
        let text = std::str::from_utf8(&result.get_output().stdout).unwrap();
        assert!(text.contains("PC05"));
        assert!(text.contains("unsupported"));
        assert!(text.contains(
            "Hold the receiver side button while inserting it into a computer USB port."
        ));
    }
}

#[test]
fn catalog_unknown_product_json_emits_structured_error_and_empty_stdout() {
    let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args(["catalog", "--product", "nonexistent", "--json"])
        .assert()
        .code(2);
    assert_eq!(result.get_output().stdout, [] as [u8; 0]);
    let error: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
    assert_eq!(error["schema_version"], 1);
    assert_eq!(error["error"]["kind"], "unknown_product");

    let human = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args(["catalog", "--product", "nonexistent"])
        .assert()
        .code(2);
    assert_eq!(human.get_output().stdout, [] as [u8; 0]);
    assert!(
        String::from_utf8_lossy(&human.get_output().stderr)
            .contains("Unknown catalog product 'nonexistent'")
    );
}

fn mix_kk_elves_chain(u_words: &[u32]) -> Vec<u8> {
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
    let mut out = Vec::with_capacity(u_words.len() * 4);
    let mut prev = 0_u32;
    for (i, &u) in u_words.iter().enumerate() {
        let mixed = if i == 0 {
            u
        } else {
            let mut t = 0_u32;
            for (j, &row) in T_ROWS.iter().enumerate() {
                if (prev & row).count_ones() & 1 != 0 {
                    t |= 1 << j;
                }
            }
            u ^ t
        };
        out.extend_from_slice(&mixed.to_le_bytes());
        prev = mixed;
    }
    out
}

fn synthetic_pc05() -> Vec<u8> {
    let mut buf = vec![0_u8; 40 * 1024];
    buf[0..4].copy_from_slice(&0x2000_0000_u32.to_le_bytes());
    buf[4..8].copy_from_slice(&0x0000_0231_u32.to_le_bytes());
    buf[0x40..0x44].copy_from_slice(&0x0001_0a81_u32.to_le_bytes());
    buf[0x100..0x100 + 12].copy_from_slice(b"GuliKit PC05");
    buf
}

fn synthetic_ns38() -> Vec<u8> {
    let mut u = vec![0_u32; (48 * 1024) / 4];
    u[0] = 0xeb01_abfc;
    u[1] = 0xe5e7_7015;
    mix_kk_elves_chain(&u)
}

fn synthetic_ns35() -> Vec<u8> {
    let mut buf = vec![0_u8; gulikit_core::ns35::FULL_IMAGE_SIZE];
    let start = gulikit_core::ns35::APP_SLICE_OFFSET + gulikit_core::ns35::TRAILER_CRC_START;
    let end = gulikit_core::ns35::APP_SLICE_OFFSET + gulikit_core::ns35::TRAILER_CRC_END;
    let crc = gulikit_core::ns35::crc32_jamcrc(&buf[start..end]);
    buf[end..end + 4].copy_from_slice(&crc.to_le_bytes());
    buf
}

fn crc32_iso(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn stored_single_file_zip(name: &str, data: &[u8]) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let crc = crc32_iso(data);
    let size = u32::try_from(data.len()).unwrap();
    let name_len = u16::try_from(name_bytes.len()).unwrap();

    let mut out = Vec::new();
    // Local file header.
    out.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
    out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0_u16.to_le_bytes()); // flags
    out.extend_from_slice(&0_u16.to_le_bytes()); // compression (stored)
    out.extend_from_slice(&0_u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0_u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(data);

    let cd_offset = u32::try_from(out.len()).unwrap();
    // Central directory header.
    out.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
    out.extend_from_slice(&20_u16.to_le_bytes()); // version made by
    out.extend_from_slice(&20_u16.to_le_bytes()); // version needed
    out.extend_from_slice(&0_u16.to_le_bytes()); // flags
    out.extend_from_slice(&0_u16.to_le_bytes()); // compression
    out.extend_from_slice(&0_u16.to_le_bytes()); // mod time
    out.extend_from_slice(&0_u16.to_le_bytes()); // mod date
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // extra len
    out.extend_from_slice(&0_u16.to_le_bytes()); // comment len
    out.extend_from_slice(&0_u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0_u16.to_le_bytes()); // internal attrs
    out.extend_from_slice(&0_u32.to_le_bytes()); // external attrs
    out.extend_from_slice(&0_u32.to_le_bytes()); // local header offset
    out.extend_from_slice(name_bytes);

    let cd_size = u32::try_from(out.len()).unwrap() - cd_offset;
    // End of central directory.
    out.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0_u16.to_le_bytes()); // cd start disk
    out.extend_from_slice(&1_u16.to_le_bytes()); // entries on disk
    out.extend_from_slice(&1_u16.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0_u16.to_le_bytes()); // comment len
    out
}

#[test]
fn package_inspect_supports_multi_product_bin_and_zip_with_structural_guards() {
    let dir = tempfile::tempdir().unwrap();

    let pc05_payload = synthetic_pc05();
    let ns38_payload = synthetic_ns38();
    let es_payload = vec![0x5a_u8; 32 * 1024];
    let ns35_payload = synthetic_ns35();

    let cases = [
        ("pc05", "PC05_V2.0.bin", pc05_payload.clone(), "2.0"),
        ("ns38", "NS38_V5.9.bin", ns38_payload, "5.9"),
        ("es", "ES_V4.6.bin", es_payload, "4.6"),
        ("ns35", "NS35_V1.0.bin", ns35_payload.clone(), "1.0"),
    ];
    for (product, filename, payload, expected_version) in cases {
        let path = dir.path().join(filename);
        std::fs::write(&path, &payload).unwrap();

        let json_out = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
            .args(["package", "inspect"])
            .arg(&path)
            .args(["--product", product, "--component", "main", "--json"])
            .assert()
            .success();
        let output: Value = serde_json::from_slice(&json_out.get_output().stdout).unwrap();
        assert_eq!(output["schema_version"], 1);
        assert_eq!(output["product"], product);
        assert_eq!(output["hardware_verified"], false);
        assert_eq!(output["package"]["product_id"], product);
        assert_eq!(output["package"]["version"], expected_version);
        assert_eq!(output["package"]["payload_size"], payload.len());
        assert_eq!(output["package"]["source_url"], "local://untested");

        let human = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
            .args(["package", "inspect"])
            .arg(&path)
            .args(["--product", product, "--component", "main"])
            .assert()
            .success();
        let text = std::str::from_utf8(&human.get_output().stdout).unwrap();
        assert!(text.contains("Untested — at your own risk"), "{text}");
    }

    // Stored single-entry ZIP works offline for pc05 without --model.
    let pc05_zip = dir.path().join("PC05_V2.0.zip");
    std::fs::write(
        &pc05_zip,
        stored_single_file_zip("PC05_V2.0.bin", &pc05_payload),
    )
    .unwrap();
    let zip_out = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args(["package", "inspect"])
        .arg(&pc05_zip)
        .args(["--product", "pc05", "--component", "main", "--json"])
        .assert()
        .success();
    let zip_json: Value = serde_json::from_slice(&zip_out.get_output().stdout).unwrap();
    assert_eq!(zip_json["product"], "pc05");
    assert_eq!(zip_json["hardware_verified"], false);
    assert_eq!(zip_json["package"]["member"], "PC05_V2.0.bin");

    // Wrong-model / wrong-variant filenames are rejected.
    let wrong_pc05 = dir.path().join("NS38_V2.0.bin");
    std::fs::write(&wrong_pc05, &pc05_payload).unwrap();
    let wrong_es = dir.path().join("ES_PRO_V4.6.bin");
    std::fs::write(&wrong_es, vec![0x5a_u8; 32 * 1024]).unwrap();

    // Bad-structure images (wrong header / corrupted CRC) are rejected.
    let bad_pc05 = dir.path().join("PC05_V2.0_bad.bin");
    std::fs::write(&bad_pc05, vec![0xaa_u8; 40 * 1024]).unwrap();
    let bad_ns38 = dir.path().join("NS38_V5.9_bad.bin");
    std::fs::write(&bad_ns38, vec![0x11_u8; 48 * 1024]).unwrap();
    let mut corrupt_ns35 = ns35_payload;
    let crc_offset = gulikit_core::ns35::APP_SLICE_OFFSET + gulikit_core::ns35::TRAILER_CRC_END;
    corrupt_ns35[crc_offset] ^= 0xff;
    let bad_ns35 = dir.path().join("NS35_V1.0_bad.bin");
    std::fs::write(&bad_ns35, &corrupt_ns35).unwrap();

    for (product, path) in [
        ("pc05", wrong_pc05),
        ("es", wrong_es),
        ("pc05", bad_pc05),
        ("ns38", bad_ns38),
        ("ns35", bad_ns35),
    ] {
        let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
            .args(["package", "inspect"])
            .arg(&path)
            .args(["--product", product, "--component", "main", "--json"])
            .assert()
            .code(3);
        assert_eq!(result.get_output().stdout, [] as [u8; 0]);
        let error: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
        assert_eq!(error["schema_version"], 1);
        assert_eq!(error["error"]["kind"], "package_rejected");
    }
}

#[test]
fn product_errors_and_confirm_untested_guards_run_before_io() {
    let dir = tempfile::tempdir().unwrap();
    let pc05_bin = dir.path().join("PC05_V2.0.bin");
    std::fs::write(&pc05_bin, synthetic_pc05()).unwrap();

    // Unknown product in package inspect, probe, and update.
    for args in [
        vec![
            "package",
            "inspect",
            "missing.bin",
            "--product",
            "unknown-pad",
            "--component",
            "main",
            "--json",
        ],
        vec![
            "probe",
            "--product",
            "unknown-pad",
            "--component",
            "main",
            "--confirm-untested",
            "--json",
        ],
    ] {
        let result = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
            .args(args)
            .assert()
            .code(2);
        assert_eq!(result.get_output().stdout, [] as [u8; 0]);
        let error: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
        assert_eq!(error["error"]["kind"], "unknown_product");
    }

    // Unsupported component for a single-component adapter.
    let unsupported = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .args(["package", "inspect"])
        .arg(&pc05_bin)
        .args(["--product", "pc05", "--component", "bluetooth", "--json"])
        .assert()
        .code(2);
    let error: Value = serde_json::from_slice(&unsupported.get_output().stderr).unwrap();
    assert_eq!(error["error"]["kind"], "unsupported_component");

    // Non-ns39 probe requires --confirm-untested, not --confirm-ns39.
    for extra in [vec![], vec!["--confirm-ns39"]] {
        let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"));
        cmd.args([
            "probe",
            "--product",
            "pc05",
            "--component",
            "main",
            "--json",
        ]);
        cmd.args(extra);
        let result = cmd.assert().code(2);
        assert_eq!(result.get_output().stdout, [] as [u8; 0]);
        let error: Value = serde_json::from_slice(&result.get_output().stderr).unwrap();
        assert_eq!(error["error"]["kind"], "confirmation_required");
        assert!(
            error["error"]["message"]
                .as_str()
                .unwrap()
                .contains("--confirm-untested")
        );
    }
}

#[test]
fn update_confirm_untested_and_bad_package_guards_run_before_io() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("attempt.jsonl");
    let pc05_bin = dir.path().join("PC05_V2.0.bin");
    std::fs::write(&pc05_bin, synthetic_pc05()).unwrap();

    // Non-ns39 update requires --confirm-untested before touching records or packages.
    let missing_confirm = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .arg("update")
        .arg(&pc05_bin)
        .args(["--product", "pc05", "--component", "main", "--record"])
        .arg(&record)
        .arg("--json")
        .assert()
        .code(2);
    assert!(!record.exists());
    let error: Value = serde_json::from_slice(&missing_confirm.get_output().stderr).unwrap();
    assert_eq!(error["error"]["kind"], "confirmation_required");

    // Non-ns39 update validates package structure before creating a record.
    let bad_pc05 = dir.path().join("PC05_V2.0_bad.bin");
    std::fs::write(&bad_pc05, vec![0xaa_u8; 40 * 1024]).unwrap();
    let bad_update = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .arg("update")
        .arg(&bad_pc05)
        .args([
            "--product",
            "pc05",
            "--component",
            "main",
            "--confirm-untested",
            "--record",
        ])
        .arg(&record)
        .arg("--json")
        .assert()
        .code(3);
    assert!(!record.exists());
    let error: Value = serde_json::from_slice(&bad_update.get_output().stderr).unwrap();
    assert_eq!(error["error"]["kind"], "package_rejected");

    // NS39 update with --product ns39 still requires --confirm-ns39.
    let ns39_missing = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .arg("update")
        .arg(&pc05_bin)
        .args([
            "--product",
            "ns39",
            "--component",
            "main",
            "--confirm-untested",
            "--record",
        ])
        .arg(&record)
        .arg("--json")
        .assert()
        .code(2);
    assert!(!record.exists());
    let error: Value = serde_json::from_slice(&ns39_missing.get_output().stderr).unwrap();
    assert_eq!(error["error"]["kind"], "confirmation_required");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--confirm-ns39")
    );
}

#[test]
fn verify_requires_matching_confirmation_flag_for_ns39_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("verify.jsonl");
    let ns39_attempt = dir.path().join("ns39-attempt.jsonl");
    let ns39_release = &gulikit_core::package::catalog()[0];
    let attempt_json = serde_json::json!({
        "event": "attempt_result",
        "schema_version": 1,
        "record_finalized": true,
        "package": ns39_release,
        "transfer": {"outcome": "transfer_completed_awaiting_verification"},
        "target": {"generation": 1}
    });
    std::fs::write(
        &ns39_attempt,
        format!("{}\n", serde_json::to_string(&attempt_json).unwrap()),
    )
    .unwrap();

    let verify_none = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .arg("verify")
        .arg(&ns39_attempt)
        .arg("--record")
        .arg(&record)
        .args(["--confirm-same-controller", "--json"])
        .assert()
        .code(2);
    assert!(!record.exists());
    let error: Value = serde_json::from_slice(&verify_none.get_output().stderr).unwrap();
    assert_eq!(error["error"]["kind"], "confirmation_required");

    // Verifying an NS39 receipt with --confirm-untested is refused.
    let verify_wrong = Command::new(assert_cmd::cargo::cargo_bin!("gulikit-updater"))
        .arg("verify")
        .arg(&ns39_attempt)
        .arg("--record")
        .arg(&record)
        .args(["--confirm-untested", "--confirm-same-controller", "--json"])
        .assert()
        .code(2);
    assert!(!record.exists());
    let error: Value = serde_json::from_slice(&verify_wrong.get_output().stderr).unwrap();
    assert_eq!(error["error"]["kind"], "confirmation_required");
    assert!(
        error["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--confirm-ns39")
    );
}
