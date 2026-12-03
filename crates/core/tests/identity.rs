use gulikit_core::{
    identity::{
        ConnectionMode, DeviceCatalog, DeviceIdentification, FlashSupport, IdentificationReport,
        ProductCategory, SHARED_RUNTIME_SWITCH_PRO_USB, SHARED_RUNTIME_XINPUT_USB,
        SHARED_RUNTIME_ZHIXU_USB, SHARED_UPDATE_BLUETOOTH_USB, SHARED_UPDATE_MAIN_USB,
        UsbDeviceObservation, identify_connected, rebind_update_attachment,
        update_attachment_requires_fresh_binding,
    },
    profile::{
        Compatibility, CompatibilityRequest, ComponentKind, IdentityObservation, Prerequisite,
        ProfileRegistry, SupportPolicy, UsbId,
    },
};
use std::borrow::Cow;
use std::collections::BTreeSet;

fn obs(ancestor: u64, generation: u64, usb: UsbId) -> UsbDeviceObservation {
    UsbDeviceObservation {
        ancestor,
        generation,
        usb,
        manufacturer: None,
        product_string: None,
        bcd_device: None,
        storage_vendor: None,
        storage_product: None,
        volume_label: None,
    }
}

#[test]
fn catalog_covers_all_22_products_and_marks_only_ns39_supported_for_flashing() {
    let catalog = DeviceCatalog::shared();
    assert_eq!(catalog.entries().len(), 22);

    let expected_ids = [
        "ns39",
        "ns38",
        "ns37",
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
        "ns35",
    ];
    let unique_ids: BTreeSet<&str> = catalog.entries().iter().map(|e| e.id).collect();
    assert_eq!(unique_ids.len(), 22);
    for id in expected_ids {
        assert!(catalog.get(id).is_some(), "missing catalog entry {id}");
    }

    assert_eq!(catalog.by_category(ProductCategory::Controller).count(), 18);
    assert_eq!(catalog.by_category(ProductCategory::Adapter).count(), 3);
    assert_eq!(catalog.by_category(ProductCategory::Dock).count(), 1);

    let supported: Vec<&str> = catalog
        .supported_for_flashing()
        .map(|entry| entry.id)
        .collect();
    assert_eq!(supported, ["ns39"]);

    for entry in catalog.entries() {
        assert_ne!(entry.display_name, "");
        assert_ne!(entry.family, "");
        assert!(
            !entry.components.is_empty(),
            "{} has no components",
            entry.id
        );
        for component in entry.components {
            assert_ne!(component.entry_instructions, "");
        }
        if entry.id == "ns39" {
            assert_eq!(entry.flash_support, FlashSupport::Supported);
        } else {
            assert_eq!(entry.flash_support, FlashSupport::Unsupported);
        }
    }

    assert_eq!(catalog.by_model_code("ns08").count(), 2);
    assert_eq!(catalog.by_model_code("ns09").count(), 3);
    assert_eq!(catalog.by_family("kk3").count(), 3);
}

#[test]
fn already_connected_runtime_device_distinguishes_specific_product_string_from_generic_shared_ids()
{
    let mut specific = obs(10, 1, SHARED_RUNTIME_ZHIXU_USB);
    specific.manufacturer = Some("ZhiXu".into());
    specific.product_string = Some("GuliKit KK3 Max (NS39)".into());

    assert_eq!(
        identify_connected(&[specific]),
        IdentificationReport::Single(DeviceIdentification::Exact {
            ancestor: 10,
            generation: 1,
            usb: SHARED_RUNTIME_ZHIXU_USB,
            mode: Some(ConnectionMode::Runtime),
            product_id: Cow::Borrowed("ns39"),
            flash_support: FlashSupport::Supported,
        })
    );

    // Real-world NS39 runtime presentation ("ZhiXu" / "GuliKit Controller A") is generic and shared.
    let mut generic_runtime = obs(11, 1, SHARED_RUNTIME_ZHIXU_USB);
    generic_runtime.manufacturer = Some("ZhiXu".into());
    generic_runtime.product_string = Some("GuliKit Controller A".into());

    for runtime_obs in [
        generic_runtime,
        obs(12, 1, SHARED_RUNTIME_ZHIXU_USB),
        obs(13, 1, SHARED_RUNTIME_XINPUT_USB),
        obs(14, 1, SHARED_RUNTIME_SWITCH_PRO_USB),
    ] {
        let report = identify_connected(std::slice::from_ref(&runtime_obs));
        match report {
            IdentificationReport::Single(ident @ DeviceIdentification::FamilyAmbiguous { .. }) => {
                assert_eq!(ident.mode(), Some(&ConnectionMode::Runtime));
                assert_eq!(ident.flash_support(), FlashSupport::Unsupported);
                assert!(ident.catalog_entry().is_none());
            }
            other => panic!("expected FamilyAmbiguous for {runtime_obs:?}, got {other:?}"),
        }
    }
}

#[test]
fn reports_no_device_and_unknown_devices_honestly() {
    assert_eq!(identify_connected(&[]), IdentificationReport::NoDevice);

    let mut unrelated = obs(99, 1, UsbId::new(0x1234, 0x5678));
    unrelated.manufacturer = Some("Acme".into());
    unrelated.product_string = Some("Generic USB Mouse".into());

    assert_eq!(
        identify_connected(&[unrelated]),
        IdentificationReport::Single(DeviceIdentification::Unknown {
            ancestor: 99,
            generation: 1,
            usb: UsbId::new(0x1234, 0x5678),
        })
    );
}

#[test]
fn unsupported_models_are_identified_with_unsupported_flash_and_own_guidance() {
    let mut ns35 = obs(20, 1, UsbId::new(0x1f29, 0x87e1));
    ns35.product_string = Some("GuliKit Switch 2 Dock NS35".into());
    match identify_connected(&[ns35]) {
        IdentificationReport::Single(ident) => {
            let entry = ident.catalog_entry().expect("exact NS35 entry");
            assert_eq!(entry.id, "ns35");
            assert_eq!(entry.category, ProductCategory::Dock);
            assert_eq!(ident.flash_support(), FlashSupport::Unsupported);
            assert!(
                entry.components[0]
                    .entry_instructions
                    .contains("AC ADAPTER")
            );
        }
        other => panic!("expected Single Exact for NS35, got {other:?}"),
    }

    let mut pc05_by_volume = obs(21, 1, UsbId::new(0x34d3, 0x1100));
    pc05_by_volume.volume_label = Some("GuliKitPC05".into());
    match identify_connected(&[pc05_by_volume]) {
        IdentificationReport::Single(ident) => {
            let entry = ident.catalog_entry().expect("exact PC05 entry");
            assert_eq!(entry.id, "pc05");
            assert_eq!(entry.category, ProductCategory::Adapter);
            assert_eq!(ident.flash_support(), FlashSupport::Unsupported);
            assert!(
                entry.components[0]
                    .entry_instructions
                    .contains("side button")
            );
        }
        other => panic!("expected Single Exact for PC05, got {other:?}"),
    }

    let mut dg3 = obs(22, 1, UsbId::new(0x34d3, 0x1100));
    dg3.volume_label = Some("Gulikit Dg3".into());
    assert_eq!(
        identify_connected(&[dg3]),
        IdentificationReport::Single(DeviceIdentification::Exact {
            ancestor: 22,
            generation: 1,
            usb: UsbId::new(0x34d3, 0x1100),
            mode: Some(ConnectionMode::UpdateMode(ComponentKind::Other(
                Cow::Borrowed("adapter"),
            ))),
            product_id: Cow::Borrowed("kk3-hyperlink-adapter"),
            flash_support: FlashSupport::Unsupported,
        })
    );

    let mut ns38 = obs(23, 1, SHARED_RUNTIME_XINPUT_USB);
    ns38.product_string = Some("GuliKit KK3 Pro (NS38)".into());
    match identify_connected(&[ns38]) {
        IdentificationReport::Single(ident) => {
            let entry = ident.catalog_entry().expect("exact NS38 entry");
            assert_eq!(entry.id, "ns38");
            assert_eq!(entry.category, ProductCategory::Controller);
            assert_eq!(ident.flash_support(), FlashSupport::Unsupported);
            assert_eq!(entry.components.len(), 2);
        }
        other => panic!("expected Single Exact for NS38, got {other:?}"),
    }

    let mut ns37 = obs(24, 1, SHARED_UPDATE_BLUETOOTH_USB);
    ns37.product_string = Some("GuliKit KK3 (NS37)".into());
    match identify_connected(&[ns37]) {
        IdentificationReport::Single(ident) => {
            let entry = ident.catalog_entry().expect("exact NS37 entry");
            assert_eq!(entry.id, "ns37");
            assert_eq!(ident.flash_support(), FlashSupport::Unsupported);
            assert!(entry.components[0].entry_instructions.contains("Set"));
        }
        other => panic!("expected Single Exact for NS37, got {other:?}"),
    }

    for (product_name, expected_id) in [
        ("GuliKit Elves 2 (NS58)", "ns58"),
        ("GuliKit Elves 2 Pro (NS59)", "ns59"),
        ("GuliKit ES", "es"),
        ("GuliKit ES Pro", "es-pro"),
        ("GuliKit ES Max", "es-max"),
        ("GuliKit Goku 2 (NS36)", "ns36"),
        ("GuliKit Original KingKong (NS08)", "kingkong-original"),
        ("GuliKit KingKong 2 (NS08)", "kingkong-2"),
    ] {
        let mut device = obs(25, 1, SHARED_RUNTIME_ZHIXU_USB);
        device.product_string = Some(product_name.into());
        match identify_connected(&[device]) {
            IdentificationReport::Single(ident) => {
                assert_eq!(ident.catalog_entry().unwrap().id, expected_id);
                assert_eq!(ident.flash_support(), FlashSupport::Unsupported);
            }
            other => panic!("expected Exact {expected_id} for {product_name}, got {other:?}"),
        }
    }
}

#[test]
fn shared_update_ids_and_conflicting_evidence_never_claim_exact_ns39() {
    // Observed NS39 Main update presentation without model-specific product string stays FamilyAmbiguous.
    let mut main_update = obs(30, 1, SHARED_UPDATE_MAIN_USB);
    main_update.storage_vendor = Some("GULI".into());
    main_update.storage_product = Some("Disk".into());
    main_update.volume_label = Some("GuliKit".into());

    match identify_connected(&[main_update]) {
        IdentificationReport::Single(DeviceIdentification::FamilyAmbiguous {
            mode,
            candidate_ids,
            ..
        }) => {
            assert_eq!(mode, Some(ConnectionMode::UpdateMode(ComponentKind::Main)));
            assert!(candidate_ids.iter().any(|id| id == "ns39"));
            assert!(candidate_ids.iter().any(|id| id == "ns38"));
            assert!(candidate_ids.len() > 2);
        }
        other => panic!("expected FamilyAmbiguous for shared Main update ID, got {other:?}"),
    }

    // Observed NS39 Bluetooth update presentation without model-specific product string stays FamilyAmbiguous.
    let mut bt_update = obs(31, 1, SHARED_UPDATE_BLUETOOTH_USB);
    bt_update.manufacturer = Some("Update".into());
    bt_update.product_string = Some("USB2.0 Device".into());
    bt_update.storage_vendor = Some("Gamepad".into());
    bt_update.storage_product = Some("Updater".into());

    match identify_connected(&[bt_update]) {
        IdentificationReport::Single(DeviceIdentification::FamilyAmbiguous {
            mode,
            candidate_ids,
            ..
        }) => {
            assert_eq!(
                mode,
                Some(ConnectionMode::UpdateMode(ComponentKind::Bluetooth))
            );
            assert!(candidate_ids.iter().any(|id| id == "ns39"));
            assert!(candidate_ids.iter().any(|id| id == "ns37"));
            assert!(candidate_ids.iter().any(|id| id == "ns59"));
        }
        other => panic!("expected FamilyAmbiguous for shared BT update ID, got {other:?}"),
    }

    // Shared TT Bluetooth volume label narrows to TT Pro / TT Max only.
    let mut tt_bt = obs(32, 1, SHARED_UPDATE_MAIN_USB);
    tt_bt.volume_label = Some("GuliKit BT".into());
    match identify_connected(&[tt_bt]) {
        IdentificationReport::Single(DeviceIdentification::FamilyAmbiguous {
            family,
            candidate_ids,
            ..
        }) => {
            assert_eq!(family, "tt");
            assert_eq!(
                candidate_ids,
                vec![Cow::Borrowed("ns68"), Cow::Borrowed("ns69")]
            );
        }
        other => panic!("expected TT FamilyAmbiguous, got {other:?}"),
    }

    // Shared model codes NS08 and NS09 alone are ambiguous.
    for (code, expected_count) in [("NS08", 2), ("NS09", 3)] {
        let mut shared_code = obs(33, 1, SHARED_RUNTIME_ZHIXU_USB);
        shared_code.product_string = Some(format!("GuliKit {code}"));
        match identify_connected(&[shared_code]) {
            IdentificationReport::Single(DeviceIdentification::FamilyAmbiguous {
                candidate_ids,
                ..
            }) => assert_eq!(candidate_ids.len(), expected_count),
            other => panic!("expected FamilyAmbiguous for {code}, got {other:?}"),
        }
    }

    // Conflicting product strings, volume labels, or incompatible modes must report Conflicting.
    let mut mixed_models = obs(34, 1, SHARED_RUNTIME_ZHIXU_USB);
    mixed_models.product_string = Some("GuliKit KK3 Max NS38".into());
    assert!(matches!(
        identify_connected(&[mixed_models]),
        IdentificationReport::Single(DeviceIdentification::Conflicting { .. })
    ));

    let mut wrong_code = obs(35, 1, SHARED_RUNTIME_ZHIXU_USB);
    wrong_code.product_string = Some("GuliKit KingKong 2 (NS09)".into());
    assert!(matches!(
        identify_connected(&[wrong_code]),
        IdentificationReport::Single(DeviceIdentification::Conflicting { .. })
    ));

    let mut label_mismatch = obs(36, 1, SHARED_UPDATE_MAIN_USB);
    label_mismatch.product_string = Some("GuliKit KK3 Pro (NS38)".into());
    label_mismatch.volume_label = Some("GuliKitPC05".into());
    assert!(matches!(
        identify_connected(&[label_mismatch]),
        IdentificationReport::Single(DeviceIdentification::Conflicting { .. })
    ));

    let mut dock_on_bt = obs(37, 1, SHARED_UPDATE_BLUETOOTH_USB);
    dock_on_bt.product_string = Some("GuliKit Switch 2 Dock (NS35)".into());
    assert!(matches!(
        identify_connected(&[dock_on_bt]),
        IdentificationReport::Single(DeviceIdentification::Conflicting { .. })
    ));

    let mut bt_with_volume = obs(38, 1, SHARED_UPDATE_BLUETOOTH_USB);
    bt_with_volume.volume_label = Some("GuliKit".into());
    assert!(matches!(
        identify_connected(&[bt_with_volume]),
        IdentificationReport::Single(DeviceIdentification::Conflicting { .. })
    ));
}

#[test]
fn handles_multiple_connected_devices_and_correlates_single_ancestor_views() {
    let mut first = obs(100, 1, SHARED_RUNTIME_ZHIXU_USB);
    first.product_string = Some("GuliKit KK3 Max (NS39)".into());

    let mut second = obs(200, 1, SHARED_UPDATE_MAIN_USB);
    second.volume_label = Some("GuliKitPC05".into());

    match identify_connected(&[first, second]) {
        IdentificationReport::MultipleDevices(devices) => {
            assert_eq!(devices.len(), 2);
            assert_eq!(devices[0].catalog_entry().unwrap().id, "ns39");
            assert_eq!(devices[1].catalog_entry().unwrap().id, "pc05");
        }
        other => panic!("expected MultipleDevices, got {other:?}"),
    }

    // Multiple views of the same USB ancestor collapse into one Single identification.
    let usb_view = obs(300, 1, SHARED_UPDATE_MAIN_USB);
    let mut volume_view = obs(300, 1, SHARED_UPDATE_MAIN_USB);
    volume_view.volume_label = Some("GuliKitPC05".into());
    assert_eq!(
        identify_connected(&[usb_view, volume_view]),
        IdentificationReport::Single(DeviceIdentification::Exact {
            ancestor: 300,
            generation: 1,
            usb: SHARED_UPDATE_MAIN_USB,
            mode: Some(ConnectionMode::UpdateMode(ComponentKind::Other(
                Cow::Borrowed("receiver"),
            ))),
            product_id: Cow::Borrowed("pc05"),
            flash_support: FlashSupport::Unsupported,
        })
    );

    // Conflicting models or mismatched generations on the same USB ancestor report Conflicting.
    let mut gen_one = obs(301, 1, SHARED_RUNTIME_ZHIXU_USB);
    gen_one.product_string = Some("GuliKit KK3 Max (NS39)".into());
    let mut gen_two = obs(301, 2, SHARED_RUNTIME_ZHIXU_USB);
    gen_two.product_string = Some("GuliKit KK3 Max (NS39)".into());
    assert!(matches!(
        identify_connected(&[gen_one, gen_two]),
        IdentificationReport::Single(DeviceIdentification::Conflicting { .. })
    ));

    let mut same_anc_ns39 = obs(302, 1, SHARED_RUNTIME_ZHIXU_USB);
    same_anc_ns39.product_string = Some("GuliKit KK3 Max (NS39)".into());
    let mut same_anc_ns38 = obs(302, 1, SHARED_RUNTIME_ZHIXU_USB);
    same_anc_ns38.product_string = Some("GuliKit KK3 Pro (NS38)".into());
    assert!(matches!(
        identify_connected(&[same_anc_ns39, same_anc_ns38]),
        IdentificationReport::Single(DeviceIdentification::Conflicting { .. })
    ));
}

#[test]
fn skipping_normal_mode_and_starting_directly_in_update_mode_requires_no_runtime_step() {
    let mut update_obs = obs(400, 7, SHARED_UPDATE_MAIN_USB);
    update_obs.storage_vendor = Some("GULI".into());
    update_obs.storage_product = Some("Disk".into());
    update_obs.volume_label = Some("GuliKit".into());

    assert!(update_attachment_requires_fresh_binding(None, &update_obs));

    let binding = rebind_update_attachment(None, &update_obs);
    assert!(binding.fresh_binding_required);
    assert!(!binding.assumed_same_physical_unit);
    assert!(binding.prior_runtime_hint.is_none());
    assert!(matches!(
        binding.update_identification,
        DeviceIdentification::FamilyAmbiguous { .. }
    ));

    // With explicit operator attestation for NS39, the update path remains usable without normal mode.
    let registry = ProfileRegistry::production();
    let profile_identity = registry.identify_production(&IdentityObservation {
        usb: Some(binding.update_identification.usb()),
        component: Some(ComponentKind::Main),
        attested_profile_id: Some(Cow::Borrowed("ns39")),
        ..IdentityObservation::default()
    });
    assert_eq!(
        registry.evaluate_production(&CompatibilityRequest {
            identity: &profile_identity,
            component: &ComponentKind::Main,
            product_generation: None,
            hardware_revision: None,
            satisfied_prerequisites: &[
                Prerequisite::Host(Cow::Borrowed("native-update-adapter")),
                Prerequisite::SeparateUpdateMode,
            ],
            policy: SupportPolicy::ProductionOnly,
        }),
        Compatibility::Supported
    );
}

#[test]
fn transitioning_from_runtime_to_update_attachment_never_assumes_same_physical_unit() {
    let mut runtime_obs = obs(500, 1, SHARED_RUNTIME_ZHIXU_USB);
    runtime_obs.product_string = Some("GuliKit KK3 Max (NS39)".into());

    let mut ambiguous_update = obs(501, 2, SHARED_UPDATE_MAIN_USB);
    ambiguous_update.storage_vendor = Some("GULI".into());
    ambiguous_update.storage_product = Some("Disk".into());
    ambiguous_update.volume_label = Some("GuliKit".into());

    assert!(update_attachment_requires_fresh_binding(
        Some(&runtime_obs),
        &ambiguous_update
    ));

    let binding = rebind_update_attachment(Some(&runtime_obs), &ambiguous_update);
    assert!(binding.fresh_binding_required);
    assert!(!binding.assumed_same_physical_unit);
    assert_eq!(
        binding
            .prior_runtime_hint
            .as_ref()
            .and_then(DeviceIdentification::catalog_entry)
            .map(|entry| entry.id),
        Some("ns39")
    );
    // Crucial: the update attachment must remain FamilyAmbiguous rather than inheriting NS39 from runtime.
    assert!(matches!(
        binding.update_identification,
        DeviceIdentification::FamilyAmbiguous { .. }
    ));
    assert_eq!(
        binding.update_identification.flash_support(),
        FlashSupport::Unsupported
    );

    // If a different physical model is plugged in for update, it is identified on its own evidence.
    let mut swapped_update = obs(502, 3, SHARED_UPDATE_MAIN_USB);
    swapped_update.product_string = Some("GuliKit KK3 Pro (NS38)".into());
    let swapped_binding = rebind_update_attachment(Some(&runtime_obs), &swapped_update);
    assert!(swapped_binding.fresh_binding_required);
    assert!(!swapped_binding.assumed_same_physical_unit);
    assert_eq!(
        swapped_binding
            .update_identification
            .catalog_entry()
            .map(|entry| entry.id),
        Some("ns38")
    );
    assert_eq!(
        swapped_binding.update_identification.flash_support(),
        FlashSupport::Unsupported
    );
}
