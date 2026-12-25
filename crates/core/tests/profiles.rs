use gulikit_core::{
    package::{Component, Model},
    profile::{
        Compatibility, CompatibilityRequest, ComponentCapability, ComponentKind, DeviceProfile,
        HardwareRevision, IdentityMatch, IdentityObservation, Prerequisite, ProductGeneration,
        ProfileError, ProfileRegistry, ReadbackCapability, RevisionRule, SupportLevel,
        SupportPolicy, TransportKind, UsbId,
    },
    update::{
        BluetoothPort, CommandRecord, DestinationCreationError, MainPort, Outcome, Progress,
        SubmissionError, TransferRecord, Verification, update_bluetooth_with_progress,
        update_main_with_progress, verify_restart,
    },
    version::{BT_SIGNATURE, VersionPolicy},
};
use std::borrow::Cow;

const FAKE_FAMILY_USB: UsbId = UsbId::new(0x1209, 0x4201);

fn kx_pad_fixture_profile() -> DeviceProfile {
    DeviceProfile {
        id: Cow::Borrowed("kx-pad-fixture"),
        display_name: Cow::Borrowed("KX Pad (Fixture Only)"),
        family: Cow::Borrowed("kx-family"),
        production_model: None,
        support_level: SupportLevel::FixtureOnly,
        supported_generations: vec![ProductGeneration::new("gen2")],
        requires_generation: true,
        revision_rules: vec![
            RevisionRule {
                revision: HardwareRevision::new("rev-a"),
                supported: false,
                extra_prerequisites: vec![],
            },
            RevisionRule {
                revision: HardwareRevision::new("rev-b"),
                supported: true,
                extra_prerequisites: vec![Prerequisite::Calibration],
            },
        ],
        prerequisites: vec![],
        components: vec![ComponentCapability {
            component: ComponentKind::Other(Cow::Borrowed("controller")),
            transport: TransportKind::Extension(Cow::Borrowed("hid-packet-v1")),
            update_mode_usb: Some(FAKE_FAMILY_USB),
            update_mode_entry: Some(Cow::Borrowed("Hold Home + X while plugging USB-C")),
            readback: ReadbackCapability::PostRestartOnly,
            requires_explicit_confirmation: false,
            prerequisites: vec![Prerequisite::SeparateUpdateMode],
            post_update_prerequisites: vec![
                Prerequisite::NormalBootAfterMain,
                Prerequisite::Calibration,
            ],
        }],
    }
}

fn kx_dongle_fixture_profile() -> DeviceProfile {
    DeviceProfile {
        id: Cow::Borrowed("kx-dongle-fixture"),
        display_name: Cow::Borrowed("KX Dongle (Fixture Only)"),
        family: Cow::Borrowed("kx-family"),
        production_model: None,
        support_level: SupportLevel::FixtureOnly,
        supported_generations: vec![ProductGeneration::new("gen1")],
        requires_generation: true,
        revision_rules: vec![],
        prerequisites: vec![Prerequisite::Host(Cow::Borrowed("fixture-hid-bridge"))],
        components: vec![ComponentCapability {
            component: ComponentKind::Other(Cow::Borrowed("dongle")),
            transport: TransportKind::Extension(Cow::Borrowed("hid-packet-v1")),
            update_mode_usb: Some(FAKE_FAMILY_USB),
            update_mode_entry: Some(Cow::Borrowed("Hold pairing pinhole for 3 seconds")),
            readback: ReadbackCapability::None,
            requires_explicit_confirmation: false,
            prerequisites: vec![Prerequisite::SeparateUpdateMode],
            post_update_prerequisites: vec![],
        }],
    }
}

fn registry_with_fixtures() -> ProfileRegistry {
    let mut registry = ProfileRegistry::production();
    registry.register(kx_pad_fixture_profile()).unwrap();
    registry.register(kx_dongle_fixture_profile()).unwrap();
    registry
}

#[test]
fn builtin_ns39_profile_declares_separate_modes_readback_and_prerequisites() {
    let registry = ProfileRegistry::production();
    let profiles: Vec<_> = registry.production_profiles().collect();
    assert_eq!(profiles.len(), 1);
    let ns39 = profiles[0];
    assert_eq!(ns39.id, "ns39");
    assert_eq!(ns39.production_model, Some(Model::Kk3Max));
    assert_eq!(ns39.support_level, SupportLevel::Production);

    let main = ns39.component(&ComponentKind::Main).unwrap();
    assert_eq!(main.transport, TransportKind::MainVolume);
    assert_eq!(main.update_mode_usb, Some(UsbId::new(0x34d3, 0x1100)));
    assert_eq!(main.readback, ReadbackCapability::VerifiedText);
    assert!(main.readback.supports_prewrite_numeric_readback());
    assert!(main.requires_explicit_confirmation);
    assert!(
        main.prerequisites
            .contains(&Prerequisite::SeparateUpdateMode)
    );
    assert!(
        main.post_update_prerequisites
            .contains(&Prerequisite::NormalBootAfterMain)
    );

    let bluetooth = ns39.component(&ComponentKind::Bluetooth).unwrap();
    assert_eq!(bluetooth.transport, TransportKind::VendorScsiBot);
    assert_eq!(bluetooth.update_mode_usb, Some(UsbId::new(0x8087, 0x1024)));
    assert_eq!(bluetooth.readback, ReadbackCapability::VendorScsiF1);
    assert!(bluetooth.readback.supports_prewrite_numeric_readback());
    assert!(bluetooth.requires_explicit_confirmation);
    assert!(
        bluetooth
            .prerequisites
            .contains(&Prerequisite::SeparateUpdateMode)
    );
    assert!(
        bluetooth
            .post_update_prerequisites
            .contains(&Prerequisite::NormalBootAfterMain)
    );

    // Unconfirmed NS39 USB presentation refuses silent exact selection.
    let unconfirmed = registry.identify_production(&IdentityObservation {
        usb: Some(UsbId::new(0x34d3, 0x1100)),
        component: Some(ComponentKind::Main),
        ..IdentityObservation::default()
    });
    assert!(matches!(unconfirmed, IdentityMatch::FamilyAmbiguous { .. }));

    // Cross-component USB ID (Main volume when Bluetooth is requested) conflicts.
    let wrong_mode = registry.identify_production(&IdentityObservation {
        usb: Some(UsbId::new(0x34d3, 0x1100)),
        component: Some(ComponentKind::Bluetooth),
        attested_profile_id: Some(Cow::Borrowed("ns39")),
        ..IdentityObservation::default()
    });
    assert!(matches!(wrong_mode, IdentityMatch::Conflicting { .. }));

    // Confirmed NS39 with host + separate mode prerequisites is supported.
    let confirmed = registry.identify_production(&IdentityObservation {
        usb: Some(UsbId::new(0x8087, 0x1024)),
        component: Some(ComponentKind::Bluetooth),
        attested_profile_id: Some(Cow::Borrowed("ns39")),
        ..IdentityObservation::default()
    });
    assert_eq!(
        confirmed,
        IdentityMatch::Exact {
            profile_id: Cow::Borrowed("ns39"),
        }
    );
    let compat = registry.evaluate_production(&CompatibilityRequest {
        identity: &confirmed,
        component: &ComponentKind::Bluetooth,
        product_generation: None,
        hardware_revision: None,
        satisfied_prerequisites: &[
            Prerequisite::Host(Cow::Borrowed("native-update-adapter")),
            Prerequisite::SeparateUpdateMode,
        ],
        policy: SupportPolicy::ProductionOnly,
    });
    assert_eq!(compat, Compatibility::Supported);
}

#[test]
fn fixture_profiles_never_confer_production_support() {
    let registry = registry_with_fixtures();

    let production_ids: Vec<&str> = registry
        .production_profiles()
        .map(|profile| profile.id.as_ref())
        .collect();
    assert_eq!(production_ids, ["ns39"]);

    // Production identification ignores FixtureOnly profiles.
    let prod_ident = registry.identify_production(&IdentityObservation {
        usb: Some(FAKE_FAMILY_USB),
        component: Some(ComponentKind::Other(Cow::Borrowed("dongle"))),
        attested_profile_id: Some(Cow::Borrowed("kx-dongle-fixture")),
        ..IdentityObservation::default()
    });
    assert_eq!(prod_ident, IdentityMatch::Unknown);

    // Even if an Exact IdentityMatch is supplied, evaluate_production refuses FixtureOnly profiles.
    let exact_fixture = IdentityMatch::Exact {
        profile_id: Cow::Borrowed("kx-dongle-fixture"),
    };
    let dongle_component = ComponentKind::Other(Cow::Borrowed("dongle"));
    let compat = registry.evaluate_production(&CompatibilityRequest {
        identity: &exact_fixture,
        component: &dongle_component,
        product_generation: Some(&ProductGeneration::new("gen1")),
        hardware_revision: None,
        satisfied_prerequisites: &[
            Prerequisite::Host(Cow::Borrowed("fixture-hid-bridge")),
            Prerequisite::SeparateUpdateMode,
        ],
        policy: SupportPolicy::AllowFixtures,
    });
    assert!(matches!(compat, Compatibility::UnsupportedDevice(_)));
}

#[test]
fn fake_family_refuses_shared_usb_ambiguity_and_unknown_or_conflicting_identities() {
    let registry = registry_with_fixtures();
    let controller = ComponentKind::Other(Cow::Borrowed("controller"));

    let ambiguous = registry.identify(
        &IdentityObservation {
            usb: Some(FAKE_FAMILY_USB),
            ..IdentityObservation::default()
        },
        SupportPolicy::AllowFixtures,
    );
    assert_eq!(
        ambiguous,
        IdentityMatch::FamilyAmbiguous {
            family: Cow::Borrowed("kx-family"),
            candidate_profile_ids: vec![
                Cow::Borrowed("kx-pad-fixture"),
                Cow::Borrowed("kx-dongle-fixture"),
            ],
        }
    );
    assert!(matches!(
        registry.evaluate(&CompatibilityRequest {
            identity: &ambiguous,
            component: &controller,
            product_generation: Some(&ProductGeneration::new("gen2")),
            hardware_revision: Some(&HardwareRevision::new("rev-b")),
            satisfied_prerequisites: &[Prerequisite::SeparateUpdateMode, Prerequisite::Calibration],
            policy: SupportPolicy::AllowFixtures,
        }),
        Compatibility::UnsupportedDevice(_)
    ));

    assert_eq!(
        registry.identify(
            &IdentityObservation {
                usb: Some(UsbId::new(0xffff, 0x0001)),
                ..IdentityObservation::default()
            },
            SupportPolicy::AllowFixtures,
        ),
        IdentityMatch::Unknown
    );
    assert!(matches!(
        registry.identify(
            &IdentityObservation {
                usb: Some(FAKE_FAMILY_USB),
                attested_profile_id: Some(Cow::Borrowed("ns39")),
                ..IdentityObservation::default()
            },
            SupportPolicy::AllowFixtures,
        ),
        IdentityMatch::Conflicting { .. }
    ));
}

#[test]
fn fake_family_enforces_revision_gating_prerequisites_and_no_numeric_readback() {
    let registry = registry_with_fixtures();
    let controller = ComponentKind::Other(Cow::Borrowed("controller"));
    let dongle = ComponentKind::Other(Cow::Borrowed("dongle"));

    let exact_pad = registry.identify(
        &IdentityObservation {
            usb: Some(FAKE_FAMILY_USB),
            component: Some(controller.clone()),
            attested_profile_id: Some(Cow::Borrowed("kx-pad-fixture")),
            ..IdentityObservation::default()
        },
        SupportPolicy::AllowFixtures,
    );
    assert_eq!(
        exact_pad,
        IdentityMatch::Exact {
            profile_id: Cow::Borrowed("kx-pad-fixture"),
        }
    );

    for (generation, revision) in [
        ("gen1", Some("rev-b")),
        ("gen2", Some("rev-a")),
        ("gen2", None),
    ] {
        let rev = revision.map(HardwareRevision::new);
        assert!(matches!(
            registry.evaluate(&CompatibilityRequest {
                identity: &exact_pad,
                component: &controller,
                product_generation: Some(&ProductGeneration::new(generation)),
                hardware_revision: rev.as_ref(),
                satisfied_prerequisites: &[
                    Prerequisite::SeparateUpdateMode,
                    Prerequisite::Calibration
                ],
                policy: SupportPolicy::AllowFixtures,
            }),
            Compatibility::UnsupportedRevision(_)
        ));
    }

    assert_eq!(
        registry.evaluate(&CompatibilityRequest {
            identity: &exact_pad,
            component: &controller,
            product_generation: Some(&ProductGeneration::new("gen2")),
            hardware_revision: Some(&HardwareRevision::new("rev-b")),
            satisfied_prerequisites: &[Prerequisite::SeparateUpdateMode],
            policy: SupportPolicy::AllowFixtures,
        }),
        Compatibility::PrerequisiteMissing(vec![Prerequisite::Calibration])
    );
    assert_eq!(
        registry.evaluate(&CompatibilityRequest {
            identity: &exact_pad,
            component: &controller,
            product_generation: Some(&ProductGeneration::new("gen2")),
            hardware_revision: Some(&HardwareRevision::new("rev-b")),
            satisfied_prerequisites: &[Prerequisite::SeparateUpdateMode, Prerequisite::Calibration],
            policy: SupportPolicy::AllowFixtures,
        }),
        Compatibility::Supported
    );

    let dongle_cap = registry
        .get("kx-dongle-fixture")
        .unwrap()
        .component(&dongle)
        .unwrap();
    assert_eq!(dongle_cap.readback, ReadbackCapability::None);
    assert!(!dongle_cap.readback.supports_prewrite_numeric_readback());
    assert!(!dongle_cap.readback.supports_post_restart_readback());
    let exact_dongle = IdentityMatch::Exact {
        profile_id: Cow::Borrowed("kx-dongle-fixture"),
    };
    assert_eq!(
        registry.evaluate(&CompatibilityRequest {
            identity: &exact_dongle,
            component: &dongle,
            product_generation: Some(&ProductGeneration::new("gen1")),
            hardware_revision: None,
            satisfied_prerequisites: &[Prerequisite::SeparateUpdateMode],
            policy: SupportPolicy::AllowFixtures,
        }),
        Compatibility::PrerequisiteMissing(vec![Prerequisite::Host(Cow::Borrowed(
            "fixture-hid-bridge"
        ))])
    );
    assert_eq!(
        registry.evaluate(&CompatibilityRequest {
            identity: &exact_dongle,
            component: &dongle,
            product_generation: Some(&ProductGeneration::new("gen1")),
            hardware_revision: None,
            satisfied_prerequisites: &[
                Prerequisite::Host(Cow::Borrowed("fixture-hid-bridge")),
                Prerequisite::SeparateUpdateMode,
            ],
            policy: SupportPolicy::AllowFixtures,
        }),
        Compatibility::Supported
    );
}

// --- Second protocol extension fixture & shared fake frontend/renderer ---

trait PacketExtensionPort {
    fn open_session(&mut self) -> Result<(), String>;
    fn send_packet(&mut self, sequence: u8, chunk: &[u8]) -> Result<usize, SubmissionError>;
    fn commit(&mut self) -> Result<(), String>;
    fn finish(&mut self) -> Result<(), String>;
}

struct FakeHidPacketPort {
    chunks_sent: usize,
    fail_on_sequence: Option<u8>,
}

impl PacketExtensionPort for FakeHidPacketPort {
    fn open_session(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn send_packet(&mut self, sequence: u8, chunk: &[u8]) -> Result<usize, SubmissionError> {
        if self.fail_on_sequence == Some(sequence) {
            return Err("Packet NAK after submission".into());
        }
        self.chunks_sent += 1;
        Ok(chunk.len())
    }

    fn commit(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn finish(&mut self) -> Result<(), String> {
        Ok(())
    }
}

/// Extension protocol runner reusing shared `gulikit_core::update` contracts (`TransferRecord`,
/// `Progress`, `Outcome`, `CommandRecord`, `VersionPolicy`) without modifying NS39 protocol logic.
fn run_packet_extension_update(
    profile: &DeviceProfile,
    component: &ComponentKind,
    compatibility: &Compatibility,
    port: &mut impl PacketExtensionPort,
    payload: &[u8],
    policy: VersionPolicy,
    mut progress: impl FnMut(Progress),
) -> TransferRecord {
    let mut record = TransferRecord {
        version_policy: policy,
        ..TransferRecord::default()
    };
    if *compatibility != Compatibility::Supported {
        record.error = Some(format!("Incompatible target: {compatibility:?}"));
        let _ = port.finish();
        return record;
    }
    let Some(capability) = profile.component(component) else {
        record.error = Some("Missing component capability".into());
        let _ = port.finish();
        return record;
    };
    if capability.readback == ReadbackCapability::None {
        // Explicit absence of numeric readback: never fabricate a version string.
        record.prewrite_version = None;
    } else {
        record.prewrite_version = Some("post-restart-only".into());
    }
    if let Err(error) = port.open_session() {
        record.error = Some(error);
        let _ = port.finish();
        return record;
    }
    for (index, chunk) in payload.chunks(64).enumerate() {
        let sequence = u8::try_from(index).unwrap_or(u8::MAX);
        match port.send_packet(sequence, chunk) {
            Ok(confirmed) => {
                record.bytes_submitted += chunk.len();
                record.bytes_confirmed += confirmed;
                record.commands.push(CommandRecord {
                    index,
                    opcode: sequence,
                    requested: chunk.len(),
                    confirmed,
                    error: None,
                });
                progress(Progress {
                    submitted: record.bytes_submitted,
                    confirmed: record.bytes_confirmed,
                    total: payload.len(),
                });
            }
            Err(error) => {
                if error.may_have_been_submitted {
                    record.bytes_submitted += chunk.len();
                }
                record.commands.push(CommandRecord {
                    index,
                    opcode: sequence,
                    requested: chunk.len(),
                    confirmed: 0,
                    error: Some(error.message.clone()),
                });
                record.error = Some(error.message);
                record.outcome = if record.bytes_submitted > 0 {
                    Outcome::OutcomeUnknown
                } else {
                    Outcome::Refused
                };
                if let Err(cleanup) = port.finish() {
                    record.cleanup_errors.push(cleanup);
                }
                return record;
            }
        }
    }
    if let Err(error) = port.commit() {
        record.error = Some(error);
        record.outcome = Outcome::OutcomeUnknown;
    } else {
        record.outcome = Outcome::TransferCompletedAwaitingVerification;
    }
    if let Err(cleanup) = port.finish() {
        record.cleanup_errors.push(cleanup);
    }
    record
}

struct FakeMainPort {
    version_text: Vec<u8>,
    written: usize,
}

impl MainPort for FakeMainPort {
    fn prepare_write(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn read_version(&mut self) -> Result<Vec<u8>, String> {
        Ok(self.version_text.clone())
    }
    fn check_session(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn create_destination(&mut self, _member: &str) -> Result<(), DestinationCreationError> {
        Ok(())
    }
    fn write(&mut self, bytes: &[u8]) -> Result<usize, SubmissionError> {
        self.written += bytes.len();
        Ok(bytes.len())
    }
    fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn close(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn volume_flush(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn wait_for_completion(
        &mut self,
        _cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<bool, String> {
        Ok(true)
    }
    fn finish(&mut self) -> Result<(), String> {
        Ok(())
    }
}

struct FakeBtPort {
    version_reply: Vec<u8>,
    blocks: usize,
}

impl BluetoothPort for FakeBtPort {
    fn prepare_write(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn check_session(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn command(&mut self, opcode: u8, data: &[u8]) -> Result<Vec<u8>, SubmissionError> {
        match opcode {
            0xf1 => Ok(self.version_reply.clone()),
            0xf0 => {
                assert_eq!(data.len(), 512);
                self.blocks += 1;
                Ok(Vec::new())
            }
            0xf2 => Ok(vec![0]),
            other => Err(SubmissionError::before(format!(
                "unexpected opcode {other:#x}"
            ))),
        }
    }
    fn finish(&mut self) -> Result<(), String> {
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RenderedScreen {
    title: String,
    support_badge: &'static str,
    version_status: String,
    compatibility_status: String,
    progress_summary: String,
    outcome: Outcome,
    next_steps: Vec<String>,
}

fn render_screen(
    profile: &DeviceProfile,
    component: &ComponentKind,
    compatibility: &Compatibility,
    transfer: &TransferRecord,
    progress_events: &[Progress],
) -> RenderedScreen {
    let capability = profile.component(component).unwrap();
    let support_badge = match profile.support_level {
        SupportLevel::Production => "PRODUCTION",
        SupportLevel::FixtureOnly => "FIXTURE ONLY (NOT PRODUCTION SUPPORTED)",
    };
    let version_status = match capability.readback {
        ReadbackCapability::VerifiedText | ReadbackCapability::VendorScsiF1 => transfer
            .prewrite_version
            .clone()
            .unwrap_or_else(|| "Pending numeric readback".into()),
        ReadbackCapability::PostRestartOnly => "Post-restart verification only".into(),
        ReadbackCapability::None => "No numeric version readback".into(),
    };
    let compatibility_status = match compatibility {
        Compatibility::Supported => "Supported".into(),
        Compatibility::PrerequisiteMissing(missing) => format!(
            "Prerequisite missing: {}",
            missing
                .iter()
                .map(|item| item.summary().into_owned())
                .collect::<Vec<_>>()
                .join("; ")
        ),
        Compatibility::UnsupportedRevision(reason) => format!("Unsupported revision: {reason}"),
        Compatibility::UnsupportedDevice(reason) => format!("Unsupported device: {reason}"),
    };
    let progress_summary = progress_events.last().map_or_else(
        || "0 / 0 bytes".into(),
        |p| {
            format!(
                "{} / {} bytes ({} confirmed)",
                p.submitted, p.total, p.confirmed
            )
        },
    );
    let mut next_steps: Vec<String> = capability
        .post_update_prerequisites
        .iter()
        .map(|item| item.summary().into_owned())
        .collect();
    if capability.readback == ReadbackCapability::None
        && transfer.outcome.awaits_restart_verification()
    {
        next_steps.push(
            "Confirm completion visually; device provides no numeric version readback".into(),
        );
    }
    RenderedScreen {
        title: format!("{} · {}", profile.display_name, component),
        support_badge,
        version_status,
        compatibility_status,
        progress_summary,
        outcome: transfer.outcome,
        next_steps,
    }
}

fn synthetic_main_package() -> gulikit_core::package::VerifiedPackage {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    let payload = vec![0x5a; 51_500];
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        zip.start_file(
            "GuliKit_NS39_V5.9.bin",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(&payload).unwrap();
        zip.finish().unwrap();
    }
    let archive = cursor.into_inner();
    let selection = gulikit_core::package::ArchiveSelection::try_from(
        gulikit_core::package::ArchiveSelectionData {
            archive_revision: "0123456789012345678901234567890123456789".into(),
            path: "/kk3-max/base/v5.9/GuliKit_NS39_V5.9.zip".into(),
            product_id: None,
            component: Component::Main,
            version: "5.9".into(),
            archive: "GuliKit_NS39_V5.9.zip".into(),
            archive_size: archive.len() as u64,
            archive_sha256: hex::encode(Sha256::digest(&archive)),
            firmware_member: "GuliKit_NS39_V5.9.bin".into(),
            member_size: payload.len() as u64,
            member_sha256: hex::encode(Sha256::digest(&payload)),
            payload_size: payload.len() as u64,
            payload_sha256: hex::encode(Sha256::digest(&payload)),
            source_url: "https://www.gulikit.com/newsinfo/887152.html".into(),
            parser: gulikit_core::package::ArchiveParserKind::MainBinV1,
            bt_signature: None,
        },
    )
    .unwrap();
    gulikit_core::package::VerifiedPackage::inspect_selected(&archive, &selection).unwrap()
}

fn synthetic_bt_package() -> gulikit_core::package::VerifiedPackage {
    use sha2::{Digest, Sha256};
    use std::io::Write;
    let payload = vec![0xa5; 1024];
    let mut exe = vec![0u8; 0x900];
    exe[..2].copy_from_slice(b"MZ");
    exe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    exe[0x80..0x84].copy_from_slice(b"PE\0\0");
    exe[0x84..0x86].copy_from_slice(&0x14c_u16.to_le_bytes());
    exe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    exe[0x94..0x96].copy_from_slice(&224_u16.to_le_bytes());
    exe[0x98..0x9a].copy_from_slice(&0x10b_u16.to_le_bytes());
    let sec = 0x178;
    exe[sec..sec + 5].copy_from_slice(b".data");
    exe[sec + 8..sec + 12].copy_from_slice(&0x700_u32.to_le_bytes());
    exe[sec + 12..sec + 16].copy_from_slice(&0x17_3000_u32.to_le_bytes());
    exe[sec + 16..sec + 20].copy_from_slice(&0x700_u32.to_le_bytes());
    exe[sec + 20..sec + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    exe[0x4d0..0x4e0].copy_from_slice(&BT_SIGNATURE);
    exe[0x4e0..0x4e2].copy_from_slice(&507_u16.to_le_bytes());
    exe[0x4e4..0x4e8].copy_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
    exe[0x4f0..0x4f0 + payload.len()].copy_from_slice(&payload);
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut cursor);
        zip.start_file(
            "NS39_BT_V5.07.exe",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(&exe).unwrap();
        zip.finish().unwrap();
    }
    let archive = cursor.into_inner();
    let selection = gulikit_core::package::ArchiveSelection::try_from(
        gulikit_core::package::ArchiveSelectionData {
            archive_revision: "0123456789012345678901234567890123456789".into(),
            path: "/kk3-max/bluetooth/v5.07/NS39_BT_V5.07.zip".into(),
            product_id: None,
            component: Component::Bluetooth,
            version: "5.07".into(),
            archive: "NS39_BT_V5.07.zip".into(),
            archive_size: archive.len() as u64,
            archive_sha256: hex::encode(Sha256::digest(&archive)),
            firmware_member: "NS39_BT_V5.07.exe".into(),
            member_size: exe.len() as u64,
            member_sha256: hex::encode(Sha256::digest(&exe)),
            payload_size: payload.len() as u64,
            payload_sha256: hex::encode(Sha256::digest(&payload)),
            source_url: "https://www.gulikit.com/newsinfo/915900.html".into(),
            parser: gulikit_core::package::ArchiveParserKind::BluetoothPeV1,
            bt_signature: None,
        },
    )
    .unwrap();
    gulikit_core::package::VerifiedPackage::inspect_selected(&archive, &selection).unwrap()
}

fn ns39_compat(registry: &ProfileRegistry, component: &ComponentKind) -> Compatibility {
    registry.evaluate_production(&CompatibilityRequest {
        identity: &IdentityMatch::Exact {
            profile_id: Cow::Borrowed("ns39"),
        },
        component,
        product_generation: None,
        hardware_revision: None,
        satisfied_prerequisites: &[
            Prerequisite::Host(Cow::Borrowed("native-update-adapter")),
            Prerequisite::SeparateUpdateMode,
        ],
        policy: SupportPolicy::ProductionOnly,
    })
}

#[test]
fn shared_fake_frontend_renderer_drives_ns39_main() {
    let registry = registry_with_fixtures();
    let ns39 = registry.get("ns39").unwrap();

    let mut main_port = FakeMainPort {
        version_text: b"www.gulikit.com\nversion 5.8\n".to_vec(),
        written: 0,
    };
    let mut main_progress = Vec::new();
    let ns39_main_record = update_main_with_progress(
        &mut main_port,
        &synthetic_main_package(),
        VersionPolicy::UpgradeOnly,
        || false,
        |p| main_progress.push(p),
    );
    let compat = ns39_compat(&registry, &ComponentKind::Main);
    let screen = render_screen(
        ns39,
        &ComponentKind::Main,
        &compat,
        &ns39_main_record,
        &main_progress,
    );
    assert_eq!(screen.support_badge, "PRODUCTION");
    assert_eq!(screen.version_status, "5.8");
    assert_eq!(screen.compatibility_status, "Supported");
    assert_eq!(
        screen.outcome,
        Outcome::TransferCompletedAwaitingVerification
    );
    assert_eq!(
        screen.progress_summary,
        "51500 / 51500 bytes (51500 confirmed)"
    );
    assert_eq!(
        verify_restart(
            ns39_main_record.outcome,
            &Verification {
                component: Component::Main,
                previous_generation: 1,
                generation: 2,
                same_unit_confirmed: true,
                model_confirmed: true,
                version: "5.9".into(),
                expected_version: "5.9".into(),
            }
        ),
        Outcome::InstalledVerified
    );
}

#[test]
fn shared_fake_frontend_renderer_drives_ns39_bluetooth() {
    let registry = registry_with_fixtures();
    let ns39 = registry.get("ns39").unwrap();

    let mut bt_reply = BT_SIGNATURE.to_vec();
    bt_reply.extend_from_slice(&506_u16.to_le_bytes());
    bt_reply.extend_from_slice(&[0, 0]);
    let mut bt_port = FakeBtPort {
        version_reply: bt_reply,
        blocks: 0,
    };
    let mut bt_progress = Vec::new();
    let bt_record = update_bluetooth_with_progress(
        &mut bt_port,
        &synthetic_bt_package(),
        VersionPolicy::UpgradeOnly,
        || false,
        |p| bt_progress.push(p),
    );
    assert_eq!(
        bt_record.outcome,
        Outcome::TransferCompletedAwaitingVerification
    );
    assert_eq!(bt_port.blocks, 2);
    let compat = ns39_compat(&registry, &ComponentKind::Bluetooth);
    let screen = render_screen(
        ns39,
        &ComponentKind::Bluetooth,
        &compat,
        &bt_record,
        &bt_progress,
    );
    assert_eq!(screen.version_status, "5.06");
    assert_eq!(screen.support_badge, "PRODUCTION");
}

#[test]
fn shared_fake_frontend_renderer_drives_second_device_no_readback_protocol() {
    let registry = registry_with_fixtures();
    let dongle = registry.get("kx-dongle-fixture").unwrap();
    let dongle_comp = ComponentKind::Other(Cow::Borrowed("dongle"));
    let dongle_compat = registry.evaluate(&CompatibilityRequest {
        identity: &IdentityMatch::Exact {
            profile_id: Cow::Borrowed("kx-dongle-fixture"),
        },
        component: &dongle_comp,
        product_generation: Some(&ProductGeneration::new("gen1")),
        hardware_revision: None,
        satisfied_prerequisites: &[
            Prerequisite::Host(Cow::Borrowed("fixture-hid-bridge")),
            Prerequisite::SeparateUpdateMode,
        ],
        policy: SupportPolicy::AllowFixtures,
    });
    let mut packet_port = FakeHidPacketPort {
        chunks_sent: 0,
        fail_on_sequence: None,
    };
    let mut ext_progress = Vec::new();
    let ext_record = run_packet_extension_update(
        dongle,
        &dongle_comp,
        &dongle_compat,
        &mut packet_port,
        &[0x33; 192],
        VersionPolicy::UpgradeOnly,
        |p| ext_progress.push(p),
    );
    assert_eq!(packet_port.chunks_sent, 3);
    let ext_screen = render_screen(
        dongle,
        &dongle_comp,
        &dongle_compat,
        &ext_record,
        &ext_progress,
    );
    assert_eq!(
        ext_screen.support_badge,
        "FIXTURE ONLY (NOT PRODUCTION SUPPORTED)"
    );
    assert_eq!(ext_screen.version_status, "No numeric version readback");
    assert_eq!(ext_screen.compatibility_status, "Supported");
    assert_eq!(
        ext_screen.outcome,
        Outcome::TransferCompletedAwaitingVerification
    );
    assert_eq!(
        ext_screen.progress_summary,
        "192 / 192 bytes (192 confirmed)"
    );
    assert_eq!(
        ext_screen.next_steps,
        vec!["Confirm completion visually; device provides no numeric version readback"]
    );
}

#[test]
fn shared_fake_frontend_renderer_handles_revision_gate_and_partial_extension_failure() {
    let registry = registry_with_fixtures();
    let pad = registry.get("kx-pad-fixture").unwrap();
    let pad_comp = ComponentKind::Other(Cow::Borrowed("controller"));

    let pad_rev_a = registry.evaluate(&CompatibilityRequest {
        identity: &IdentityMatch::Exact {
            profile_id: Cow::Borrowed("kx-pad-fixture"),
        },
        component: &pad_comp,
        product_generation: Some(&ProductGeneration::new("gen2")),
        hardware_revision: Some(&HardwareRevision::new("rev-a")),
        satisfied_prerequisites: &[Prerequisite::SeparateUpdateMode],
        policy: SupportPolicy::AllowFixtures,
    });
    let mut refused_port = FakeHidPacketPort {
        chunks_sent: 0,
        fail_on_sequence: None,
    };
    let refused = run_packet_extension_update(
        pad,
        &pad_comp,
        &pad_rev_a,
        &mut refused_port,
        &[0x44; 128],
        VersionPolicy::UpgradeOnly,
        |_| {},
    );
    assert_eq!(refused_port.chunks_sent, 0);
    assert_eq!(refused.outcome, Outcome::Refused);
    let refused_screen = render_screen(pad, &pad_comp, &pad_rev_a, &refused, &[]);
    assert!(
        refused_screen
            .compatibility_status
            .starts_with("Unsupported revision:")
    );
    assert_eq!(
        refused_screen.version_status,
        "Post-restart verification only"
    );

    let pad_rev_b = registry.evaluate(&CompatibilityRequest {
        identity: &IdentityMatch::Exact {
            profile_id: Cow::Borrowed("kx-pad-fixture"),
        },
        component: &pad_comp,
        product_generation: Some(&ProductGeneration::new("gen2")),
        hardware_revision: Some(&HardwareRevision::new("rev-b")),
        satisfied_prerequisites: &[Prerequisite::SeparateUpdateMode, Prerequisite::Calibration],
        policy: SupportPolicy::AllowFixtures,
    });
    let mut partial_port = FakeHidPacketPort {
        chunks_sent: 0,
        fail_on_sequence: Some(1),
    };
    let partial = run_packet_extension_update(
        pad,
        &pad_comp,
        &pad_rev_b,
        &mut partial_port,
        &[0x44; 128],
        VersionPolicy::UpgradeOnly,
        |_| {},
    );
    assert_eq!(partial.outcome, Outcome::OutcomeUnknown);
    assert_eq!(partial.bytes_submitted, 128);
    assert_eq!(partial.bytes_confirmed, 64);
}

#[test]
fn registry_enforces_unique_non_empty_profiles_and_family_queries() {
    let mut registry = registry_with_fixtures();
    assert_eq!(registry.all().len(), 3);
    assert_eq!(registry.by_family("kx-family").count(), 2);
    assert_eq!(registry.by_family("kk3").count(), 1);

    let mut bad = kx_dongle_fixture_profile();
    assert_eq!(
        registry.register(bad.clone()),
        Err(ProfileError::DuplicateId(Cow::Borrowed(
            "kx-dongle-fixture"
        )))
    );
    bad.id = Cow::Borrowed("");
    assert_eq!(registry.register(bad.clone()), Err(ProfileError::EmptyId));
    bad.id = Cow::Borrowed("valid-id");
    bad.family = Cow::Borrowed("");
    assert_eq!(registry.register(bad), Err(ProfileError::EmptyFamily));

    assert!(matches!(
        registry.identify_production(&IdentityObservation {
            conflicting_evidence: true,
            ..IdentityObservation::default()
        }),
        IdentityMatch::Conflicting { .. }
    ));

    let wrong_gen = registry.evaluate_production(&CompatibilityRequest {
        identity: &IdentityMatch::Exact {
            profile_id: Cow::Borrowed("ns39"),
        },
        component: &ComponentKind::Main,
        product_generation: Some(&ProductGeneration::new("kk3-pro")),
        hardware_revision: None,
        satisfied_prerequisites: &[
            Prerequisite::Host(Cow::Borrowed("native-update-adapter")),
            Prerequisite::SeparateUpdateMode,
        ],
        policy: SupportPolicy::ProductionOnly,
    });
    assert!(matches!(wrong_gen, Compatibility::UnsupportedRevision(_)));
}
