//! Renders every major screen for visual review.
//!
//! ```sh
//! GULIKIT_UI_PREVIEW_DIR=/tmp/previews cargo test -p gulikit-ui --bin gulikit-ui render_previews -- --ignored
//! ```
//! Each file is raw RGBA named `<screen>-<width>x<height>.rgba`.
use super::{
    ui_tests::{
        DemoHarness, LiveHarness, archived_package_info, click, element, layout, live_fixtures,
        save_preview,
    },
    *,
};
use gulikit_archive::{
    ArchiveSnapshot, Component as ArchiveComponent, FirmwareIndex, FirmwareMemberKind,
    ReleaseMetadata, ReleaseRecord,
};
use gulikit_ui::{
    archive::ArchiveEvent,
    archive_package::DownloadInspection,
    demo::{UsbSample, usb_sample},
    live::Event,
};
use slint::{ComponentHandle, Model};

const DEFAULT: (f32, f32) = (1080., 720.);
const MINIMUM: (f32, f32) = (880., 640.);

fn resize(ui: &AppWindow, (width, height): (f32, f32)) {
    ui.window().set_size(slint::LogicalSize::new(width, height));
    layout(ui);
}

fn capture(ui: &AppWindow, name: &str) {
    for size in [DEFAULT, MINIMUM] {
        resize(ui, size);
        // Let colour and progress transitions settle.
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(400));
        layout(ui);
        save_preview(ui, name);
    }
    resize(ui, DEFAULT);
}

fn release(product: &str, version: &str, filename: &str, changelog: &str) -> ReleaseRecord {
    let member_kind = if product == "kk3-max" {
        FirmwareMemberKind::Kk3
    } else {
        FirmwareMemberKind::RawBinary
    };
    let firmware = format!("{product} {version}");
    ReleaseRecord::measure(
        ReleaseMetadata {
            product: product.into(),
            member_kind,
            component: ArchiveComponent::Base,
            version: version.into(),
            filename: filename.into(),
            source_url: "https://www.gulikit.com/newsinfo/1076221.html".into(),
            released_at: None,
            retrieved_at: None,
            retrieved_from: None,
            changelog: Some(changelog.into()),
            changelog_source_url: None,
            firmware_member: format!("NS39_KK3_MAX_V{version}.bin"),
            published_hashes: Vec::new(),
        },
        filename.as_bytes(),
        firmware.as_bytes(),
        firmware.as_bytes(),
    )
    .unwrap()
}

fn snapshot() -> ArchiveSnapshot {
    let mut index = FirmwareIndex::empty();
    for (product, version, filename, changelog) in [
        (
            "kk3-max",
            "5.9",
            "KK3_NS38_NS39_V5.9.zip",
            "Improved analog trigger behaviour in Switch mode and fixed an occasional wake-up failure.",
        ),
        (
            "kk3-max",
            "5.7",
            "KK3_NS38_NS39_V5.7.zip",
            "Added turbo speed adjustment.",
        ),
        (
            "kk3-pro",
            "5.8",
            "KK3_NS38_NS39_V5.9.zip",
            "Improved joystick calibration.",
        ),
        (
            "hyperlink-2-pc05",
            "2.0",
            "PC05_V2.0.zip",
            "Added support for TT Pro and TT Max controllers.",
        ),
    ] {
        index
            .add(release(product, version, filename, changelog))
            .unwrap();
    }
    ArchiveSnapshot::from_parts(&"3f9c1e7a".repeat(5), &index.to_json().unwrap()).unwrap()
}

fn choose_archive(app: &LiveHarness, version: &str) {
    let snapshot = snapshot();
    let record = snapshot
        .index()
        .releases()
        .iter()
        .find(|record| record.metadata().product == "kk3-max" && record.version() == version)
        .unwrap()
        .clone();
    let label = format!("{version} · {}", record.filename());
    app.ui.invoke_archive_select(label.into());
    app.ui.invoke_archive_download();
    let info = archived_package_info(&record, snapshot.revision());
    app.send_archive(ArchiveEvent::Downloaded {
        path: format!("/cache/{}", record.filename()).into(),
        record: Box::new(record),
        inspection: Ok(DownloadInspection::Supported(info)),
    });
}

fn choose_product(ui: &AppWindow, id: &str) {
    ui.invoke_select_product(id.into());
    layout(ui);
}

#[test]
#[ignore = "writes screenshots to GULIKIT_UI_PREVIEW_DIR"]
fn render_previews() {
    // KK3 Max with the published archive.
    let app = LiveHarness::new_with_archive_snapshot(snapshot());
    app.scan(usb_sample(UsbSample::SharedId));
    capture(&app.ui, "a-kk3-max-connect");
    click(&app.ui, "Change device");
    capture(&app.ui, "a2-product-picker");
    click(&app.ui, "Release notes");
    capture(&app.ui, "g-kk3-max-release-notes");
    click(&app.ui, "Device guide");
    capture(&app.ui, "i-kk3-max-device-guide");
    click(&app.ui, "Update");
    app.inspect_main();
    choose_archive(&app, "5.9");
    capture(&app.ui, "b-kk3-max-ready");
    click(&app.ui, "Details");
    capture(&app.ui, "b2-kk3-max-ready-details");
    click(&app.ui, "Hide details");
    choose_archive(&app, "5.7");
    capture(&app.ui, "b3-kk3-max-downgrade");

    // Other products in the native app.
    let app = LiveHarness::new_with_archive_snapshot(snapshot());
    choose_product(&app.ui, "ns38");
    capture(&app.ui, "f-kk3-pro-connect-untested");
    click(&app.ui, "Device guide");
    capture(&app.ui, "f2-kk3-pro-device-guide");
    choose_product(&app.ui, "pc05");
    capture(&app.ui, "f3-hyperlink-2-connect-untested");
    choose_product(&app.ui, "ns35");
    click(&app.ui, "Inspect device");
    app.send(Event::Error(
        gulikit_ui::backend::Device::run(
            &mut gulikit_ui::backend::NativeDevice::default(),
            app.work.try_recv().unwrap(),
            &std::sync::atomic::AtomicBool::new(false),
            &mut |_| {},
        )
        .unwrap_err(),
    ));
    capture(&app.ui, "f4-dock-backend-refusal");

    // Connected-device identification.
    app.scan(usb_sample(UsbSample::TwoDevices));
    app.ui
        .invoke_select_attached(app.ui.get_attached().row_data(1).unwrap().key);
    capture(&app.ui, "h-shared-usb-chooser");
    app.scan(usb_sample(UsbSample::Conflicting));
    app.ui
        .invoke_select_attached(app.ui.get_attached().row_data(0).unwrap().key);
    capture(&app.ui, "h2-conflicting-usb");

    // Transfer phases.
    let app = LiveHarness::new_mode(true);
    app.prepare_main();
    click(&app.ui, "Update to 5.9");
    let _ = app.work.try_recv();
    app.send(Event::Progress(gulikit_core::update::Progress {
        submitted: 24_576,
        confirmed: 23_728,
        total: 51_500,
    }));
    capture(&app.ui, "c-kk3-max-writing");
    app.send(Event::Transferred {
        record: "attempt.jsonl".into(),
        result: live_fixtures::attempt(
            gulikit_core::update::Outcome::TransferCompletedAwaitingVerification,
        ),
    });
    capture(&app.ui, "d-kk3-max-restart");
    click(&app.ui, "Check version");
    let _ = app.work.try_recv();
    app.send(Event::Verified(live_fixtures::readback(8, "5.8")));
    capture(&app.ui, "d2-kk3-max-restart-mismatch");
    click(&app.ui, "Check version");
    let _ = app.work.try_recv();
    app.send(Event::Verified(live_fixtures::readback(9, "5.9")));
    capture(&app.ui, "d3-kk3-max-verified");

    let mut demo = DemoHarness::new();
    demo.click("Demo controls");
    capture(&demo.app.ui, "j-demo-controls");
    demo.click("Transfer failure");
    demo.choose_sample("Matching package");
    demo.click("Update to 5.9");
    capture(&demo.app.ui, "e-kk3-max-recovery-hold");
    demo.click("View activity log");
    capture(&demo.app.ui, "k-activity-log");

    // An untested product through the simulated workflow.
    let mut demo = DemoHarness::new();
    choose_product(&demo.app.ui, "ns38");
    demo.click("Inspect device");
    demo.choose_sample("Matching package");
    capture(&demo.app.ui, "f5-kk3-pro-ready-simulated");
    demo.click("Update to 5.8");
    capture(&demo.app.ui, "f6-kk3-pro-restart-simulated");
    let _ = element(&demo.app.ui, "Check version");
}
