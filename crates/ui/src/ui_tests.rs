use super::*;
use gulikit_core::package::Component;
use i_slint_backend_testing::{ElementHandle, TestingBackend, TestingBackendOptions};
use slint::{
    Model,
    platform::{PointerEventButton, WindowEvent},
};
use std::time::Duration;

fn init_backend() {
    // Each test thread owns its backend, clock, clipboard and windows. No desktop access.
    thread_local! {
        static INITIALIZED: () = slint::platform::set_platform(Box::new(TestingBackend::new(
            TestingBackendOptions {
                mock_time: true,
                renderer_name: Some("software".into()),
                ..Default::default()
            },
        )))
        .unwrap();
    }
    INITIALIZED.with(|()| {});
}

pub(super) fn layout(ui: &AppWindow) {
    i_slint_backend_testing::mock_elapsed_time(Duration::ZERO);
    ui.window().take_snapshot().unwrap();
}

pub(super) fn element(ui: &AppWindow, label: &str) -> ElementHandle {
    ElementHandle::find_by_accessible_label(ui, label)
        .next()
        .unwrap_or_else(|| panic!("missing UI element: {label}"))
}

pub(super) fn click(ui: &AppWindow, label: &str) {
    element(ui, label).mock_single_click(PointerEventButton::Left);
    layout(ui);
}

/// Everything the release-notes view shows for the current comparison.
fn notes_text(ui: &AppWindow) -> String {
    let releases = ui.get_changelog_releases();
    let mut text = format!(
        "{}\n{}",
        ui.get_changelog_summary(),
        ui.get_changelog_coverage()
    );
    for release in releases.iter() {
        for part in [release.heading, release.changes, release.source] {
            text.push('\n');
            text.push_str(&part);
        }
    }
    text
}

fn absent(ui: &AppWindow, label: &str) -> bool {
    ElementHandle::find_by_accessible_label(ui, label)
        .next()
        .is_none()
}

fn key(ui: &AppWindow, text: impl Into<slint::SharedString>) {
    let text = text.into();
    ui.window()
        .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
    ui.window()
        .dispatch_event(WindowEvent::KeyReleased { text });
    layout(ui);
}

fn inside_window(ui: &AppWindow, item: &ElementHandle) {
    let position = item.absolute_position();
    let size = item.size();
    let window = ui.window().size();
    assert!(size.width > 0. && size.height > 0.);
    assert!(position.x >= 0. && position.y >= 0.);
    assert!(f64::from(position.x + size.width) <= f64::from(window.width) + 1.);
    assert!(
        f64::from(position.y + size.height) <= f64::from(window.height) + 1.,
        "element y={} + height={} exceeds window height={}",
        position.y,
        size.height,
        window.height
    );
}

#[test]
fn normal_startup_never_presents_a_simulated_controller() {
    let app = LiveHarness::new();
    assert!(
        ElementHandle::find_by_accessible_label(
            &app.ui,
            "I checked the NS39 label and Max controls"
        )
        .next()
        .is_none()
    );
    assert!(
        ElementHandle::find_by_accessible_label(&app.ui, "DEMO")
            .next()
            .is_none(),
        "normal startup must use the real updater"
    );
    assert!(
        app.work.try_recv().is_err(),
        "startup must not open devices or start an update"
    );
    assert_eq!(
        element(&app.ui, "Inspect device").accessible_enabled(),
        Some(true)
    );
    app.ui.invoke_inspect_controller();
    assert!(matches!(
        app.work.try_recv().unwrap(),
        gulikit_ui::live::Work::Inspect {
            confirmed: false,
            ..
        }
    ));
    app.ui.invoke_primary_action();
    assert!(app.work.try_recv().is_err());
}

#[test]
fn changelog_opens_before_connection_and_shows_intermediate_releases() {
    let app = LiveHarness::new();
    click(&app.ui, "Release notes");
    click(&app.ui, "Bluetooth release notes");
    let notes = notes_text(&app.ui);
    for version in ["3.24", "3.26", "3.27", "3.30", "3.31", "5.03", "5.07"] {
        assert!(notes.contains(&format!("Version {version}")));
    }
    assert!(notes.contains("may be incomplete"));
    assert!(
        !app.ui.get_state().bluetooth,
        "notes must not change the update component"
    );
    assert!(
        app.work.try_recv().is_err(),
        "reading notes must not access a device"
    );
    for label in ["From version", "To version", "Compare versions"] {
        inside_window(&app.ui, &element(&app.ui, label));
    }
}

#[test]
fn changelog_reports_invalid_input_and_can_recover() {
    let app = LiveHarness::new();
    click(&app.ui, "Release notes");
    app.ui.set_changelog_from("latest".into());
    click(&app.ui, "Compare versions");
    assert!(
        app.ui
            .get_changelog_error()
            .contains("Invalid main from version")
    );
    assert_eq!(app.ui.get_changelog_releases().row_count(), 0);
    app.ui.set_changelog_from("5.8".into());
    app.ui.set_changelog_to("5.9".into());
    click(&app.ui, "Compare versions");
    assert!(app.ui.get_changelog_error().is_empty());
    assert!(notes_text(&app.ui).contains("analog trigger"));
    assert!(app.work.try_recv().is_err());
}

#[test]
fn changelog_downgrade_labels_removed_changes_and_returns_to_the_update() {
    let app = LiveHarness::new();
    click(&app.ui, "Release notes");
    click(&app.ui, "Bluetooth release notes");
    app.ui.set_changelog_from("5.07".into());
    app.ui.set_changelog_to("3.23".into());
    click(&app.ui, "Compare versions");
    assert!(notes_text(&app.ui).contains("Changes removed"));
    click(&app.ui, "Update");
    assert!(
        ElementHandle::find_by_accessible_label(&app.ui, "Compare versions")
            .next()
            .is_none()
    );
    assert!(app.work.try_recv().is_err());
}

#[test]
fn changelog_equal_versions_have_an_explicit_empty_result() {
    let app = LiveHarness::new();
    click(&app.ui, "Release notes");
    app.ui.set_changelog_from("5.9".into());
    app.ui.set_changelog_to("5.9".into());
    click(&app.ui, "Compare versions");
    assert!(notes_text(&app.ui).contains("No version change"));
    assert!(app.work.try_recv().is_err());
}

#[test]
fn changelog_fields_accept_keyboard_input() {
    let app = LiveHarness::new();
    click(&app.ui, "Release notes");
    app.ui.set_changelog_from("".into());
    app.ui.set_changelog_to("".into());
    for (label, value) in [("From version", "5.8"), ("To version", "5.9")] {
        let input = ElementHandle::find_by_accessible_label(&app.ui, label)
            .find(|item| {
                item.accessible_role() == Some(i_slint_backend_testing::AccessibleRole::TextInput)
            })
            .unwrap();
        inside_window(&app.ui, &input);
        input.mock_single_click(PointerEventButton::Left);
        key(&app.ui, value);
    }
    click(&app.ui, "Compare versions");
    assert_eq!(app.ui.get_changelog_from(), "5.8");
    assert_eq!(app.ui.get_changelog_to(), "5.9");
    assert!(notes_text(&app.ui).contains("analog trigger"));
    assert!(app.work.try_recv().is_err());
}

#[test]
fn changelog_keyboard_does_not_activate_the_ready_updater() {
    let app = LiveHarness::new_mode(true);
    app.prepare_main();
    assert!(app.ui.get_primary_enabled());
    click(&app.ui, "Release notes");
    key(&app.ui, slint::platform::Key::Return);
    key(&app.ui, " ");
    assert!(app.work.try_recv().is_err());
    assert_eq!(app.ui.get_state().page, Page::Ready);
}

#[test]
fn changelog_is_disabled_while_controller_inspection_is_busy() {
    let app = LiveHarness::new();
    app.ui.invoke_inspect_controller();
    assert!(app.work.try_recv().is_ok());
    assert!(app.ui.get_state().busy);
    assert_eq!(
        element(&app.ui, "Release notes").accessible_enabled(),
        Some(false)
    );
    click(&app.ui, "Release notes");
    assert!(
        ElementHandle::find_by_accessible_label(&app.ui, "Compare versions")
            .next()
            .is_none()
    );
    assert!(app.work.try_recv().is_err());
}

#[test]
fn desktop_renders_both_components_and_routes_confirmed_inspection() {
    use gulikit_ui::live::Work;

    let app = LiveHarness::new();
    assert!(app.work.try_recv().is_err());
    for size in [(880., 640.), (1080., 720.)] {
        app.ui
            .window()
            .set_size(slint::LogicalSize::new(size.0, size.1));
        app.ui.invoke_select_component(false);
        layout(&app.ui);
        let main = app.ui.window().take_snapshot().unwrap();
        assert!(!app.ui.get_state().bluetooth);
        assert!(
            main.as_slice()
                .iter()
                .filter(|pixel| pixel.r < 100 && pixel.g < 130 && pixel.b < 100)
                .count()
                > 1000,
            "the desktop must render content at each supported window size"
        );
        app.ui.invoke_select_component(true);
        layout(&app.ui);
        let bluetooth = app.ui.window().take_snapshot().unwrap();
        assert!(app.ui.get_state().bluetooth);
        assert_eq!(main.width(), bluetooth.width());
        assert_eq!(main.height(), bluetooth.height());
        assert_ne!(main.as_bytes(), bluetooth.as_bytes());
    }
    assert!(app.work.try_recv().is_err());
    app.ui.invoke_inspect_controller();
    assert!(matches!(
        app.work.try_recv().unwrap(),
        Work::Inspect {
            component: Component::Bluetooth,
            confirmed: false,
            ..
        }
    ));
}

#[test]
fn controller_and_button_guidance_survive_display_scale_changes() {
    let app = LiveHarness::new();
    for scale in [1., 2., 3.] {
        app.ui
            .window()
            .dispatch_event(WindowEvent::ScaleFactorChanged {
                scale_factor: scale,
            });
        let logical_size = slint::LogicalSize::new(880., 640.);
        // The testing adapter assumes 1× in set_size; provide its backing size
        // and the logical resize event separately when simulating another scale.
        app.ui.window().set_size(logical_size.to_physical(scale));
        app.ui
            .window()
            .dispatch_event(WindowEvent::Resized { size: logical_size });
        layout(&app.ui);
        let controller = element(&app.ui, "KK3 Max with APG and A ringed");
        inside_window(&app.ui, &controller);
        inside_window(&app.ui, &element(&app.ui, "A button"));
        let position = controller.absolute_position();
        let size = controller.size();
        let horizontal =
            f64::from(position.x * scale)..f64::from((position.x + size.width) * scale);
        let vertical = f64::from(position.y * scale)..f64::from((position.y + size.height) * scale);
        let snapshot = app.ui.window().take_snapshot().unwrap();
        let width = usize::try_from(snapshot.width()).unwrap();
        let ink = snapshot
            .as_slice()
            .chunks_exact(width)
            .enumerate()
            .filter(|(y, _)| vertical.contains(&f64::from(u32::try_from(*y).unwrap())))
            .flat_map(|(_, row)| row.iter().enumerate())
            .filter(|(x, pixel)| {
                horizontal.contains(&f64::from(u32::try_from(*x).unwrap()))
                    && pixel.r < 200
                    && pixel.g < 210
                    && pixel.b < 200
            })
            .count();
        assert!(
            ink > 100,
            "the controller illustration must remain visible at {scale}×"
        );
    }
}

#[test]
fn native_record_control_matches_platform_verification_support() {
    let app = LiveHarness::new();
    let record = element(&app.ui, "Open record…");
    let supported = gulikit_ui::backend::NATIVE_UPDATE_SUPPORTED;
    assert_eq!(record.accessible_enabled(), Some(supported));
    if !supported {
        click(&app.ui, "Open record…");
        assert!(app.work.try_recv().is_err());
    }
}

#[test]
fn native_ready_enables_updates_only_on_supported_platforms() {
    let app = LiveHarness::new();
    let supported = gulikit_ui::backend::NATIVE_UPDATE_SUPPORTED;
    app.prepare_main();
    assert_eq!(app.ui.get_state().page, Page::Ready);
    assert_eq!(app.ui.get_state().can_update, supported);
    assert_eq!(app.ui.get_primary_enabled(), supported);
    click(&app.ui, "Update to 5.9");
    if supported {
        assert!(matches!(
            app.work.try_recv().unwrap(),
            gulikit_ui::live::Work::Update { .. }
        ));
        assert_eq!(app.ui.get_state().page, Page::Writing);
    } else {
        assert!(app.work.try_recv().is_err());
    }
}

#[test]
fn native_primary_callback_dispatches_only_on_supported_platforms() {
    let app = LiveHarness::new();
    let supported = gulikit_ui::backend::NATIVE_UPDATE_SUPPORTED;
    app.prepare_main();
    app.ui.invoke_primary_action();
    if supported {
        assert!(matches!(
            app.work.try_recv().unwrap(),
            gulikit_ui::live::Work::Update { .. }
        ));
        assert_eq!(app.ui.get_state().page, Page::Writing);
        assert!(app.ui.get_state().busy);
    } else {
        assert!(app.work.try_recv().is_err());
        assert_eq!(app.ui.get_state().page, Page::Ready);
        assert!(!app.ui.get_state().busy);
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
#[test]
fn loaded_pending_receipt_disables_record_replacement_in_native_controls() {
    use gulikit_core::update::Outcome;
    let app = LiveHarness::new();
    app.open_record(live_fixtures::attempt(
        Outcome::TransferSubmittedPendingCompletion,
    ));
    assert_eq!(app.ui.get_state().page, Page::Restart);
    assert!(
        app.ui
            .get_state()
            .notice
            .contains("This record cannot resume a transfer.")
    );
    assert_eq!(
        element(&app.ui, "Open record…").accessible_enabled(),
        Some(false)
    );
    click(&app.ui, "Open record…");
    assert!(app.work.try_recv().is_err());
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
#[test]
fn recovery_hold_hides_connection_troubleshooting_advice() {
    use gulikit_core::update::Outcome;
    for outcome in [
        Outcome::OutcomeUnknown,
        Outcome::DestinationCreatedWithoutPayload,
    ] {
        let app = LiveHarness::new();
        let mut result = live_fixtures::attempt(outcome);
        if outcome == Outcome::DestinationCreatedWithoutPayload {
            result.transfer.bytes_submitted = 0;
            result.transfer.bytes_confirmed = 0;
            result.transfer.main_destination_created = true;
        }
        app.open_record(result);
        assert_eq!(app.ui.get_state().page, Page::Failed);
        let expected_notice = match outcome {
            Outcome::OutcomeUnknown => "Transfer outcome unknown. No retry or resume.",
            Outcome::DestinationCreatedWithoutPayload => {
                "No firmware payload bytes were submitted, but a destination file was created on the controller."
            }
            _ => unreachable!(),
        };
        assert!(app.ui.get_state().notice.starts_with(expected_notice));
        element(
            &app.ui,
            "Keep USB connected and leave the device unchanged until you inspect the operation record.",
        );
        assert!(absent(&app.ui, "Enter update mode: Main firmware"));
        assert!(absent(&app.ui, "Open record…"));
        assert!(absent(&app.ui, "Done"));
        assert_eq!(
            element(&app.ui, "Device guide").accessible_enabled(),
            Some(false)
        );
        click(&app.ui, "View activity log");
        assert_eq!(app.ui.get_panel(), Panel::Log);
        assert_eq!(app.ui.get_state().page, Page::Failed);
    }
}

#[test]
fn a_recovery_hold_replaces_whatever_view_is_open() {
    use gulikit_ui::live::{Event, Work};
    for view in ["Device guide", "Activity log"] {
        let app = LiveHarness::new_mode(true);
        app.prepare_main();
        // Invoke the bound action with another view open, then deliver the worker's result.
        app.ui.invoke_primary_action();
        assert!(matches!(app.work.try_recv().unwrap(), Work::Update { .. }));
        if view == "Activity log" {
            click(&app.ui, view);
            assert_eq!(app.ui.get_panel(), Panel::Log);
        } else {
            app.ui.set_tab(Tab::Guide);
        }
        layout(&app.ui);
        app.send(Event::WorkerFailed("worker ended before progress".into()));
        assert_eq!(app.ui.get_panel(), Panel::Product, "{view}");
        assert_eq!(app.ui.get_tab(), Tab::Update, "{view}");
        element(&app.ui, "Recovery hold. Keep USB connected.");
        element(&app.ui, "What to do now");
        assert!(absent(&app.ui, "USB identification"));
    }
}

#[path = "../tests/common/mod.rs"]
pub(super) mod live_fixtures;

pub(super) struct LiveHarness {
    pub(super) ui: AppWindow,
    _timer: slint::Timer,
    pub(super) work: std::sync::mpsc::Receiver<gulikit_ui::live::Work>,
    events: std::sync::mpsc::Sender<gulikit_ui::live::Event>,
    cancelled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    archive_events: std::sync::mpsc::Sender<gulikit_ui::archive::ArchiveEvent>,
    archive_requests: std::sync::mpsc::Receiver<gulikit_ui::archive::Request>,
    detections: std::sync::mpsc::Sender<live_ui::DetectionEvent>,
    scans: std::sync::mpsc::Sender<gulikit_ui::products::ScanOutcome>,
}
impl LiveHarness {
    fn new() -> Self {
        Self::new_mode(false)
    }
    pub(super) fn new_mode(demo: bool) -> Self {
        let (_, archive_requests) = std::sync::mpsc::channel();
        Self::with_archive(demo, None, archive_requests)
    }
    fn new_with_archive_fixture(release_count: usize) -> Self {
        Self::new_with_archive_snapshot(archive_snapshot_fixture(release_count))
    }
    pub(super) fn new_with_archive_snapshot(snapshot: gulikit_archive::ArchiveSnapshot) -> Self {
        let (requests, archive_requests) = std::sync::mpsc::channel();
        let archive = gulikit_ui::archive::ArchiveBrowser::from_snapshot(snapshot, requests);
        Self::with_archive(false, Some(archive), archive_requests)
    }
    fn with_archive(
        demo: bool,
        archive: Option<gulikit_ui::archive::ArchiveBrowser>,
        archive_requests: std::sync::mpsc::Receiver<gulikit_ui::archive::Request>,
    ) -> Self {
        init_backend();
        let (requests, work) = std::sync::mpsc::channel();
        let (events, replies) = std::sync::mpsc::channel();
        let (archive_events, archive_replies) = std::sync::mpsc::channel();
        let (detections, auto_detect) = std::sync::mpsc::channel();
        let (scans, scan_results) = std::sync::mpsc::channel();
        let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (ui, timer) = live_ui::create_test_mode(
            requests,
            replies,
            cancelled.clone(),
            live_ui::TestInputs {
                demo,
                archive: archive.map(|archive| (archive, archive_replies)),
                auto_detect: Some(auto_detect),
                scans: Some(scan_results),
            },
        )
        .unwrap();
        ui.show().unwrap();
        ui.window().set_size(slint::LogicalSize::new(880., 640.));
        layout(&ui);
        Self {
            ui,
            _timer: timer,
            work,
            events,
            cancelled,
            archive_events,
            archive_requests,
            detections,
            scans,
        }
    }
    fn tick(&self) {
        i_slint_backend_testing::mock_elapsed_time(Duration::from_millis(30));
        layout(&self.ui);
    }
    pub(super) fn scan(&self, report: gulikit_core::identity::IdentificationReport) {
        self.scans
            .send(gulikit_ui::products::ScanOutcome::Report(report))
            .unwrap();
        self.tick();
    }
    pub(super) fn send_archive(&self, event: gulikit_ui::archive::ArchiveEvent) {
        self.archive_events.send(event).unwrap();
        self.tick();
    }
    fn detect(&self, event: live_ui::DetectionEvent) {
        self.detections.send(event).unwrap();
        self.tick();
    }
    pub(super) fn send(&self, event: gulikit_ui::live::Event) {
        self.events.send(event).unwrap();
        self.tick();
    }
    pub(super) fn inspect_main(&self) {
        use gulikit_ui::live::{Event, Work};
        click(&self.ui, "Inspect device");
        assert!(matches!(
            self.work.try_recv().unwrap(),
            Work::Inspect {
                component: Component::Main,
                confirmed: false,
                ..
            }
        ));
        self.send(Event::Inspected(live_fixtures::inspection()));
    }
    pub(super) fn prepare_main(&self) {
        use gulikit_ui::live::{Event, Work};
        self.inspect_main();
        click(&self.ui, "Local ZIP…");
        if self.ui.get_demo_mode() {
            click(&self.ui, "Matching package");
            assert!(matches!(
                self.work.try_recv().unwrap(),
                Work::ChooseSample {
                    component: Component::Main,
                    sample: gulikit_ui::demo::SamplePackage::Matching,
                    ..
                }
            ));
        } else {
            assert!(matches!(
                self.work.try_recv().unwrap(),
                Work::ChoosePackage {
                    component: Component::Main,
                    ..
                }
            ));
        }
        self.send(Event::Package {
            path: "original-reviewed-package.zip".into(),
            info: live_fixtures::package(),
        });
    }
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    fn open_record(&self, result: gulikit_updater::updater::Attempt) {
        use gulikit_ui::live::{Event, Work};
        click(&self.ui, "Open record…");
        assert!(matches!(self.work.try_recv().unwrap(), Work::OpenAttempt));
        let file = tempfile::NamedTempFile::new().unwrap();
        let finalized = gulikit_platform::journal::finalize_record(
            &mut file.reopen().unwrap(),
            serde_json::to_value(result).unwrap(),
        );
        assert_eq!(finalized["record_finalized"], true);
        let prior =
            gulikit_updater::updater::PriorAttempt::parse(&std::fs::read(file.path()).unwrap())
                .unwrap();
        assert_eq!(prior.record["record_finalized"], true);
        self.send(Event::Prior {
            path: "attempt.jsonl".into(),
            prior,
        });
    }
}

fn archive_snapshot_fixture(release_count: usize) -> gulikit_archive::ArchiveSnapshot {
    use gulikit_archive::{
        ArchiveSnapshot, Component as ArchiveComponent, FirmwareIndex, FirmwareMemberKind,
        ReleaseMetadata, ReleaseRecord,
    };

    let mut index = FirmwareIndex::empty();
    for item in 0..release_count {
        let version = if item < 2 {
            "5.9".to_owned()
        } else {
            format!("{}.{}", 6 + item / 20, item % 20)
        };
        let filename = format!("NS39_KK3_MAX_V{version}_revision-{item}.zip");
        let metadata = ReleaseMetadata {
            product: "kk3-max".into(),
            member_kind: FirmwareMemberKind::Kk3,
            component: ArchiveComponent::Base,
            version,
            filename,
            source_url: "https://example.org/release".into(),
            released_at: None,
            retrieved_at: None,
            retrieved_from: Some("https://example.org/archive".into()),
            changelog: Some("Example release notes for this archive entry.".into()),
            changelog_source_url: Some("https://example.org/release".into()),
            firmware_member: "firmware.bin".into(),
            published_hashes: Vec::new(),
        };
        let archive_bytes = format!("zip-bytes-{item}").into_bytes();
        let firmware = format!("firmware-bytes-{item}").into_bytes();
        index
            .add(ReleaseRecord::measure(metadata, &archive_bytes, &firmware, &firmware).unwrap())
            .unwrap();
    }
    let bluetooth = ReleaseRecord::measure(
        ReleaseMetadata {
            product: "kk3-max".into(),
            member_kind: FirmwareMemberKind::Kk3,
            component: ArchiveComponent::Bluetooth,
            version: "3.24".into(),
            filename: "NS38_NS39_BT_V3.24.zip".into(),
            source_url: "https://example.org/bluetooth-release".into(),
            released_at: None,
            retrieved_at: None,
            retrieved_from: None,
            changelog: Some("Bluetooth release notes.".into()),
            changelog_source_url: None,
            firmware_member: "updater.exe".into(),
            published_hashes: Vec::new(),
        },
        b"bluetooth-zip",
        b"updater-member",
        b"embedded-payload",
    )
    .unwrap();
    index.add(bluetooth).unwrap();
    ArchiveSnapshot::from_parts(&"a".repeat(40), &index.to_json().unwrap()).unwrap()
}

pub(super) fn archived_package_info(
    record: &gulikit_archive::ReleaseRecord,
    revision: &str,
) -> gulikit_core::package::PackageInfo {
    use gulikit_core::package::{ArchiveParserKind, ArchiveSelection, ArchiveSelectionData};
    let payload = record.payload().unwrap();
    let component = match record.component() {
        gulikit_archive::Component::Base => Component::Main,
        gulikit_archive::Component::Bluetooth => Component::Bluetooth,
    };
    let info = gulikit_core::package::PackageInfo {
        model: gulikit_core::package::Model::Kk3Max,
        product_id: None,
        component,
        version: record.version().to_owned(),
        payload_size: usize::try_from(payload.size).unwrap(),
        payload_sha256: payload.sha256.clone(),
        archive_sha256: record.sha256().to_owned(),
        source_url: record.metadata().source_url.clone(),
        member: record.metadata().firmware_member.clone(),
        archive_selection: Some(
            ArchiveSelection::try_from(ArchiveSelectionData {
                archive_revision: revision.to_owned(),
                path: record.path().to_owned(),
                product_id: None,
                component,
                version: record.version().to_owned(),
                archive: record.filename().to_owned(),
                archive_size: record.size(),
                archive_sha256: record.sha256().to_owned(),
                firmware_member: record.metadata().firmware_member.clone(),
                member_size: record.firmware_file().size,
                member_sha256: record.firmware_file().sha256.clone(),
                payload_size: payload.size,
                payload_sha256: payload.sha256.clone(),
                source_url: record.metadata().source_url.clone(),
                parser: match component {
                    Component::Main => ArchiveParserKind::MainBinV1,
                    Component::Bluetooth => ArchiveParserKind::BluetoothPeV1,
                },
                bt_signature: None,
            })
            .unwrap(),
        ),
    };
    assert!(info.matches_archive_selection(info.archive_selection.as_ref().unwrap()));
    info
}

fn downgrade_archive_fixture() -> (
    gulikit_archive::ArchiveSnapshot,
    gulikit_archive::ReleaseRecord,
) {
    use gulikit_archive::{
        ArchiveSnapshot, Component as ArchiveComponent, FirmwareIndex, FirmwareMemberKind,
        ReleaseMetadata, ReleaseRecord,
    };
    let metadata = ReleaseMetadata {
        product: "kk3-max".into(),
        member_kind: FirmwareMemberKind::Kk3,
        component: ArchiveComponent::Base,
        version: "5.7".into(),
        filename: "KK3_NS38_NS39_V5.7.zip".into(),
        source_url: "https://example.org/firmware".into(),
        released_at: None,
        retrieved_at: None,
        retrieved_from: None,
        changelog: None,
        changelog_source_url: None,
        firmware_member: "NS39_KK3_MAX_V5.7.bin".into(),
        published_hashes: Vec::new(),
    };
    let record = ReleaseRecord::measure(metadata, b"zip", b"member", b"member").unwrap();
    let mut index = FirmwareIndex::empty();
    index.add(record.clone()).unwrap();
    let revision = "a".repeat(40);
    let snapshot = ArchiveSnapshot::from_parts(&revision, &index.to_json().unwrap()).unwrap();
    (snapshot, record)
}

#[test]
fn shared_controls_only_transfer_on_click_and_only_verify_after_fresh_readback() {
    use gulikit_core::update::{Outcome, Progress};
    use gulikit_ui::live::{Event, Work};
    let app = LiveHarness::new_mode(true);
    assert_eq!(
        element(&app.ui, "Inspect device").accessible_enabled(),
        Some(true)
    );
    assert!(app.work.try_recv().is_err());
    app.prepare_main();
    click(&app.ui, "Update to 5.9");
    assert!(matches!(
        app.work.try_recv().unwrap(),
        Work::Update {
            component: Component::Main,
            confirmed: true,
            ..
        }
    ));
    assert_eq!(
        element(&app.ui, "Bluetooth firmware, —").accessible_enabled(),
        Some(false)
    );
    i_slint_backend_testing::mock_elapsed_time(Duration::from_secs(10));
    layout(&app.ui);
    assert_eq!(
        app.ui.get_state().progress.to_bits(),
        0_f32.to_bits(),
        "wall time cannot invent transfer progress"
    );
    app.send(Event::Progress(Progress {
        submitted: 4096,
        confirmed: 79,
        total: 51500,
    }));
    assert_eq!(
        app.ui.get_state().transfer_label,
        "79 / 51500 bytes confirmed"
    );
    app.send(Event::Transferred {
        record: "attempt.jsonl".into(),
        result: live_fixtures::attempt(Outcome::TransferCompletedAwaitingVerification),
    });
    assert_eq!(app.ui.get_state().page, Page::Restart);
    assert_eq!(app.ui.get_state().main_version, "5.8");
    click(&app.ui, "Check version");
    assert!(matches!(
        app.work.try_recv().unwrap(),
        Work::Verify {
            confirmed: true,
            same_controller: true,
            ..
        }
    ));
    app.send(Event::Verified(live_fixtures::readback(8, "5.9")));
    assert_eq!(app.ui.get_state().page, Page::Verified);
    assert_eq!(app.ui.get_state().main_version, "5.9");
    assert_eq!(app.ui.get_state().bt_version, "—");
}

#[test]
fn shared_cancel_requests_backend_cancellation_without_inventing_a_result() {
    use gulikit_core::update::Progress;
    use gulikit_ui::live::Event;
    let app = LiveHarness::new_mode(true);
    app.prepare_main();
    click(&app.ui, "Update to 5.9");
    app.work.try_recv().unwrap();
    app.send(Event::Progress(Progress {
        submitted: 4096,
        confirmed: 79,
        total: 51500,
    }));
    click(&app.ui, "Cancel");
    assert!(app.cancelled.load(std::sync::atomic::Ordering::Acquire));
    assert_eq!(app.ui.get_state().page, Page::Writing);
    assert!(app.work.try_recv().is_err());
    app.send(Event::Error("Cancelled after possible submission".into()));
    assert_eq!(app.ui.get_state().page, Page::Failed);
    assert!(app.ui.get_state().notice.contains("No retry"));
}

#[test]
fn progress_updates_reuse_unchanged_text_and_still_present_recovery_holds() {
    use gulikit_core::update::Progress;
    use gulikit_ui::live::Event;
    let app = LiveHarness::new_mode(true);
    app.prepare_main();
    click(&app.ui, "Update to 5.9");
    app.work.try_recv().unwrap();
    let before = app.ui.get_state();
    for confirmed in [79, 158, 237] {
        app.send(Event::Progress(Progress {
            submitted: 4096,
            confirmed,
            total: 51500,
        }));
        let after = app.ui.get_state();
        assert_eq!(
            after.transfer_label,
            format!("{confirmed} / 51500 bytes confirmed")
        );
        for (before, after) in [
            (&before.main_version, &after.main_version),
            (&before.filename, &after.filename),
            (&before.payload, &after.payload),
            (&before.digest, &after.digest),
            (&before.notice, &after.notice),
            (&before.log, &after.log),
        ] {
            assert_eq!(before, after);
            assert_eq!(before.as_str().as_ptr(), after.as_str().as_ptr());
        }
    }
    app.send(Event::Progress(Progress {
        submitted: 4096,
        confirmed: 0,
        total: 51500,
    }));
    let held = app.ui.get_state();
    assert_eq!(held.progress.to_bits(), (237_f32 / 51_500.).to_bits());
    assert!(held.notice.contains("No retry or resume"));
    assert!(!app.ui.get_primary_enabled());
    assert_eq!(held.log.as_str().as_ptr(), before.log.as_str().as_ptr());
}

pub(super) struct DemoHarness {
    pub(super) app: LiveHarness,
    device: gulikit_ui::demo::DemoDevice,
    /// Rendering every progress event dominates the run time of catalog-wide tests.
    render_progress: bool,
}
impl DemoHarness {
    pub(super) fn new() -> Self {
        let app = LiveHarness::new_mode(true);
        Self {
            app,
            device: gulikit_ui::demo::DemoDevice::with_transfer_wait(|_| {}),
            render_progress: true,
        }
    }
    fn pump(&mut self) {
        use gulikit_ui::backend::Device;
        while let Ok(work) = self.app.work.try_recv() {
            let event = self
                .device
                .run(work, &self.app.cancelled, &mut |event| {
                    if self.render_progress
                        || !matches!(event, gulikit_ui::live::Event::Progress(_))
                    {
                        self.app.send(event);
                    }
                })
                .unwrap_or_else(gulikit_ui::live::Event::Error);
            self.app.send(event);
        }
    }
    pub(super) fn click(&mut self, label: &str) {
        click(&self.app.ui, label);
        self.pump();
    }
    fn prepare(&mut self) {
        self.click("Inspect device");
        self.choose_sample("Matching package");
    }
    pub(super) fn choose_sample(&mut self, label: &str) {
        self.click("Local ZIP…");
        self.click(label);
    }
}
#[test]
fn demo_controls_use_the_same_inspection_transfer_and_verification_callbacks() {
    let mut demo = DemoHarness::new();
    element(&demo.app.ui, "DEMO");
    demo.prepare();
    assert!(demo.app.ui.get_state().can_update);
    demo.click("Update to 5.9");
    assert_eq!(demo.app.ui.get_state().page, Page::Restart);
    assert_eq!(demo.app.ui.get_state().main_version, "5.8");
    demo.click("Check version");
    assert_eq!(demo.app.ui.get_state().page, Page::Verified);
    assert_eq!(demo.app.ui.get_state().main_version, "5.9");
}
#[test]
fn simulator_profiles_are_device_conditions_and_never_skip_to_ui_success() {
    for (label, failed) in [
        ("Normal device", false),
        ("Already current", false),
        ("Newer version", false),
        ("Identity failure", true),
        ("Transfer failure", false),
        ("Verification failure", false),
        ("Unknown version", true),
    ] {
        let mut demo = DemoHarness::new();
        demo.click("Demo controls");
        inside_window(&demo.app.ui, &element(&demo.app.ui, label));
        demo.click(label);
        assert_eq!(
            demo.app.ui.get_state().page,
            if failed { Page::Connect } else { Page::Ready },
            "{label}"
        );
        if failed {
            assert!(demo.app.ui.get_state().warning, "{label}");
        }
        assert!(
            !demo.app.ui.get_state().can_update,
            "profiles never select a package or start a transfer"
        );
    }
}
#[test]
fn simulator_menu_supports_keyboard_selection_and_escape() {
    let mut demo = DemoHarness::new();
    demo.click("Demo controls");
    key(&demo.app.ui, slint::platform::Key::Escape);
    assert_eq!(demo.app.ui.get_panel(), Panel::Product);
    demo.click("Demo controls");
    // The close button comes first, then the device conditions.
    key(&demo.app.ui, slint::platform::Key::Tab);
    key(&demo.app.ui, slint::platform::Key::Tab);
    key(&demo.app.ui, slint::platform::Key::Return);
    demo.pump();
    assert_eq!(demo.app.ui.get_state().page, Page::Ready);
}
#[test]
fn package_picker_rejects_mismatch_and_wraps_long_filename() {
    let mut demo = DemoHarness::new();
    demo.prepare();
    demo.click("Local ZIP…");
    demo.click("Wrong component");
    assert!(!demo.app.ui.get_state().can_update);
    assert_eq!(demo.app.ui.get_state().page, Page::Ready);
    // A rejected archive can be replaced directly while connected.
    demo.click("Local ZIP…");
    demo.click("Long filename");
    let state = demo.app.ui.get_state();
    let label = format!("{}, {}", state.filename, state.payload);
    let item = element(&demo.app.ui, &label);
    inside_window(&demo.app.ui, &item);
    assert!(
        item.size().height > 20.,
        "filename should wrap at minimum width"
    );
    assert!(demo.app.ui.get_state().can_update);
}
#[test]
fn simulated_connection_loss_preserves_observed_version_and_blocks_retry() {
    let mut demo = DemoHarness::new();
    demo.click("Demo controls");
    demo.click("Transfer failure");
    demo.click("Local ZIP…");
    demo.click("Matching package");
    demo.click("Update to 5.9");
    assert_eq!(demo.app.ui.get_state().page, Page::Failed);
    element(&demo.app.ui, "Recovery hold. Keep USB connected.");
    element(&demo.app.ui, "Main firmware, 5.8");
    assert!(demo.app.ui.get_state().notice.contains("No retry"));
}

#[test]
fn log_is_read_only_copyable_and_has_visible_text() {
    let mut demo = DemoHarness::new();
    demo.prepare();
    let ui = &demo.app.ui;
    ui.global::<Palette>()
        .set_color_scheme(slint::language::ColorScheme::Light);
    click(ui, "Activity log");
    let log = ElementHandle::find_by_element_id(ui, "LogView::log-text")
        .next()
        .unwrap();
    assert_eq!(log.accessible_read_only(), Some(true));
    let snapshot = ui.window().take_snapshot().unwrap();
    let position = log.absolute_position();
    let size = log.size();
    let horizontal_inset =
        f64::from(position.x.ceil()) + 4. ..f64::from((position.x + size.width).floor()) - 4.;
    let vertical_inset =
        f64::from(position.y.ceil()) + 4. ..f64::from((position.y + size.height).floor()) - 4.;
    let width = usize::try_from(snapshot.width()).unwrap();
    let mut ink_pixels = 0;
    for (y, row) in snapshot.as_slice().chunks_exact(width).enumerate() {
        if !vertical_inset.contains(&f64::from(u32::try_from(y).unwrap())) {
            continue;
        }
        for (x, pixel) in row.iter().enumerate() {
            if horizontal_inset.contains(&f64::from(u32::try_from(x).unwrap()))
                && pixel.r > 180
                && pixel.g > 180
                && pixel.b > 180
            {
                ink_pixels += 1;
            }
        }
    }
    assert!(
        ink_pixels > 20,
        "log text must be light on its dark surface"
    );

    log.mock_single_click(PointerEventButton::Left);
    key(ui, "x");
    assert_eq!(log.accessible_value().unwrap(), ui.get_state().log);
    click(ui, "Copy log");
    slint::slint! {
        export component ClipboardProbe inherits Window {
            public function read-clipboard() -> string { input.paste(); return input.text; }
            input := TextInput { single-line: false; }
        }
    }
    let probe = ClipboardProbe::new().unwrap();
    assert_eq!(probe.invoke_read_clipboard(), ui.get_state().log);
}

#[test]
fn procedure_reminder_is_prominent_and_mode_switch_waits_for_inspection() {
    use gulikit_ui::live::Work;
    let app = LiveHarness::new();
    app.prepare_main();
    click(&app.ui, "Bluetooth firmware, —");
    assert_eq!(app.ui.get_state().page, Page::Connect);
    assert!(
        app.work.try_recv().is_err(),
        "show mode instructions before asking for fresh discovery"
    );
    element(&app.ui, "Settings button (gear)");
    element(
        &app.ui,
        "Switching modes? Hold Mode to power off, turn on normally once, then power off again.",
    );
    click(&app.ui, "Inspect device");
    assert!(matches!(
        app.work.try_recv().unwrap(),
        Work::Inspect {
            component: Component::Bluetooth,
            confirmed: false,
            ..
        }
    ));
}

#[test]
fn both_component_flows_show_their_own_restart_procedure() {
    let mut demo = DemoHarness::new();
    demo.prepare();
    demo.click("Update to 5.9");
    element(
        &demo.app.ui,
        "Turn it on normally once, on USB power if the battery is low",
    );
    demo.click("Check version");
    assert_eq!(demo.app.ui.get_state().page, Page::Verified);
    demo.click("Continue to Bluetooth");
    assert_eq!(demo.app.ui.get_state().page, Page::Connect);
    element(&demo.app.ui, "Settings button (gear)");
    demo.click("Inspect device");
    demo.click("Local ZIP…");
    demo.click("Matching package");
    demo.click("Update to 5.07");
    assert_eq!(demo.app.ui.get_state().page, Page::Restart);
    element(
        &demo.app.ui,
        "Power the controller off and turn it on normally, then power it off again",
    );
    element(&demo.app.ui, "Settings button (gear)");
}

#[test]
fn mode_instructions_show_accessible_button_icons_for_the_selected_component() {
    let app = LiveHarness::new();
    layout(&app.ui);
    for (component, hold, other) in [
        (
            "Main firmware, Not connected",
            "APG button (overlapping squares)",
            "Settings button (gear)",
        ),
        (
            "Bluetooth firmware, —",
            "Settings button (gear)",
            "APG button (overlapping squares)",
        ),
    ] {
        click(&app.ui, component);
        let hold = element(&app.ui, hold);
        let a = element(&app.ui, "A button");
        for item in [&hold, &a] {
            inside_window(&app.ui, item);
        }
        for label in ["Inspect device", "Open record…"] {
            inside_window(&app.ui, &element(&app.ui, label));
        }
        assert!(
            hold.absolute_position().y < a.absolute_position().y,
            "hold the mode button before pressing A"
        );
        assert!(absent(&app.ui, other));
    }
}

pub(super) fn save_preview(ui: &AppWindow, name: &str) {
    let Some(directory) = std::env::var_os("GULIKIT_UI_PREVIEW_DIR") else {
        return;
    };
    let directory = std::path::PathBuf::from(directory);
    std::fs::create_dir_all(&directory).unwrap();
    let snapshot = ui.window().take_snapshot().unwrap();
    let path = directory.join(format!(
        "{name}-{}x{}.rgba",
        snapshot.width(),
        snapshot.height()
    ));
    std::fs::write(path, snapshot.as_bytes()).unwrap();
}

#[test]
fn offline_package_controls_show_metadata_without_claiming_a_controller() {
    use gulikit_ui::live::{Event, Work};
    let app = LiveHarness::new();
    layout(&app.ui);
    click(&app.ui, "Local ZIP…");
    assert!(matches!(
        app.work.try_recv().unwrap(),
        Work::ChoosePackage {
            component: Component::Main,
            ..
        }
    ));
    app.send(Event::Package {
        path: "offline.zip".into(),
        info: live_fixtures::package(),
    });
    assert_eq!(app.ui.get_state().page, Page::Connect);
    assert_eq!(app.ui.get_state().filename, "offline.zip");
    assert!(!app.ui.get_state().connected);
    assert!(!app.ui.get_state().can_update);
    assert!(app.work.try_recv().is_err());
    click(&app.ui, "Inspect device");
    assert!(matches!(
        app.work.try_recv().unwrap(),
        Work::Inspect {
            component: Component::Main,
            confirmed: false,
            ..
        }
    ));
    app.send(Event::Error(
        "Native device access is unavailable on this platform".into(),
    ));
    assert_eq!(app.ui.get_state().page, Page::Connect);
    assert!(app.ui.get_state().warning);
    assert!(app.ui.get_state().can_choose_package);
}

#[test]
fn archive_browser_keeps_many_versions_compact_and_hands_supported_download_to_live_app() {
    use gulikit_ui::{archive::ArchiveEvent, archive_package::DownloadInspection};

    let app = LiveHarness::new_with_archive_fixture(40);
    app.inspect_main();
    layout(&app.ui);
    let version_picker = element(&app.ui, "Target firmware version");
    inside_window(&app.ui, &version_picker);
    assert_eq!(app.ui.get_state().archive_releases.row_count(), 40);

    let selected_label = "5.9 · NS39_KK3_MAX_V5.9_revision-1.zip";
    let releases = app.ui.get_state().archive_releases;
    let target_index = (0..releases.row_count())
        .find(|index| releases.row_data(*index).unwrap() == selected_label)
        .unwrap();
    assert_eq!(app.ui.get_state().archive_selected, 0);
    click(&app.ui, "Target firmware version");
    for _ in 0..target_index {
        key(&app.ui, slint::platform::Key::DownArrow);
    }
    key(&app.ui, slint::platform::Key::Return);
    layout(&app.ui);
    let selected_index = usize::try_from(app.ui.get_state().archive_selected).unwrap();
    assert_eq!(
        app.ui
            .get_state()
            .archive_releases
            .row_data(selected_index)
            .unwrap(),
        selected_label
    );
    assert_eq!(
        element(&app.ui, "Target firmware version")
            .accessible_value()
            .unwrap(),
        selected_label
    );

    // Arrow-selecting fires download on the first move; complete it so the queued final selection dispatches.
    let first = app.archive_requests.try_recv().unwrap();
    assert!(matches!(
        first,
        gulikit_ui::archive::Request::Download { .. }
    ));
    app.send_archive(ArchiveEvent::Failed("superseded".into()));

    let request = app.archive_requests.try_recv().unwrap();
    let (snapshot, path) = match request {
        gulikit_ui::archive::Request::Download { snapshot, path } => (snapshot, path),
        gulikit_ui::archive::Request::Refresh | gulikit_ui::archive::Request::Shutdown => {
            panic!("expected archive download request")
        }
    };
    assert_eq!(snapshot.revision(), "a".repeat(40));
    assert!(path.ends_with("revision-1.zip"));

    let record = snapshot.index().find(&path).unwrap().clone();
    let cache_path = format!(
        "/Users/archive-test/Library/Caches/gulikit-updater/archives/{}/NS39_KK3_MAX_V5.9_revision-1.zip",
        "0123456789abcdef".repeat(4)
    );
    app.send_archive(ArchiveEvent::Downloaded {
        path: cache_path.clone().into(),
        record: Box::new(record),
        inspection: Ok(DownloadInspection::Supported(live_fixtures::package())),
    });
    assert_eq!(app.ui.get_state().page, Page::Ready);
    assert_eq!(
        app.ui.get_state().filename,
        "NS39_KK3_MAX_V5.9_revision-1.zip"
    );
    assert!(app.ui.get_state().archive_status.contains(&cache_path));
    assert!(app.ui.get_state().connected);
}

#[test]
fn starting_an_archive_download_clears_the_previous_candidate_even_when_download_fails() {
    use gulikit_ui::archive::ArchiveEvent;
    let app = LiveHarness::new_with_archive_fixture(4);
    app.prepare_main();
    assert_eq!(app.ui.get_state().target, "5.9");
    app.ui.invoke_archive_download();
    layout(&app.ui);
    assert_eq!(app.ui.get_state().target, "No firmware selected");
    assert!(!app.ui.get_primary_enabled());
    app.send_archive(ArchiveEvent::Failed("offline".into()));
    assert!(app.ui.get_state().archive_status.contains("offline"));
    assert_eq!(app.ui.get_state().target, "No firmware selected");
    assert!(!app.ui.get_primary_enabled());
    assert!(app.work.try_recv().is_err());
}

#[test]
fn archive_historical_download_offers_an_accessible_one_attempt_downgrade_control() {
    use gulikit_ui::{archive::ArchiveEvent, archive_package::DownloadInspection};

    let (snapshot, record) = downgrade_archive_fixture();
    let revision = snapshot.revision().to_owned();
    let app = LiveHarness::new_with_archive_snapshot(snapshot);
    app.prepare_main();
    app.ui.invoke_archive_download();
    layout(&app.ui);
    assert!(matches!(
        app.archive_requests.try_recv().unwrap(),
        gulikit_ui::archive::Request::Download { .. }
    ));

    let cache_path = "/cache/KK3_NS38_NS39_V5.7.zip";
    app.send_archive(ArchiveEvent::Downloaded {
        path: cache_path.into(),
        record: Box::new(record.clone()),
        inspection: Ok(DownloadInspection::Supported(archived_package_info(
            &record, &revision,
        ))),
    });

    assert_eq!(app.ui.get_state().target, "5.7");
    assert!(app.ui.get_state().is_downgrade);
    assert!(app.ui.get_state().can_allow_downgrade);
    let checkbox = element(&app.ui, "Allow downgrade to 5.7");
    assert_eq!(checkbox.accessible_enabled(), Some(true));
    inside_window(&app.ui, &checkbox);
    checkbox.invoke_accessible_default_action();
    layout(&app.ui);
    assert!(app.ui.get_allow_downgrade());

    if gulikit_ui::backend::NATIVE_UPDATE_SUPPORTED {
        assert!(app.ui.get_primary_enabled());
        app.ui.invoke_primary_action();
        let gulikit_ui::live::Work::Update {
            policy,
            expected_package,
            ..
        } = app.work.try_recv().unwrap()
        else {
            panic!("expected archived downgrade update request");
        };
        assert_eq!(policy, gulikit_core::version::VersionPolicy::AllowDowngrade);
        assert!(expected_package.archive_selection.is_some());
        assert!(
            !app.ui.get_allow_downgrade(),
            "consent is consumed at start"
        );
    } else {
        assert!(!app.ui.get_primary_enabled());
        assert!(app.work.try_recv().is_err());
    }
}

#[test]
fn archive_combo_visible_value_tracks_rust_index_projection() {
    use gulikit_archive::ArchiveSnapshot;
    use gulikit_ui::archive::ArchiveEvent;

    let app = LiveHarness::new_with_archive_fixture(4);
    app.inspect_main();
    let combo = element(&app.ui, "Target firmware version");
    let releases = app.ui.get_state().archive_releases;
    let selected = releases.row_data(1).unwrap();
    assert!(selected.starts_with("6.2 · "));

    click(&app.ui, "Target firmware version");
    key(&app.ui, slint::platform::Key::DownArrow);
    key(&app.ui, slint::platform::Key::Return);
    assert_eq!(app.ui.get_state().archive_selected, 1);
    assert_eq!(combo.accessible_value().unwrap(), selected);
    // Complete the triggered download before refreshing so the snapshot swap applies.
    app.send_archive(ArchiveEvent::Failed("cancelled".into()));

    let refreshed = archive_snapshot_fixture(5);
    let refreshed_index = refreshed.index().to_json().unwrap();
    let refreshed = ArchiveSnapshot::from_parts(&"b".repeat(40), &refreshed_index).unwrap();
    app.send_archive(ArchiveEvent::Refreshed(Ok(refreshed)));
    assert_eq!(app.ui.get_state().archive_selected, 2);
    assert_eq!(
        app.ui.get_state().archive_releases.row_data(2).unwrap(),
        selected
    );
    assert_eq!(combo.accessible_value().unwrap(), selected);
}

#[test]
fn transfer_worker_failure_before_progress_disables_all_device_actions() {
    use gulikit_ui::live::{Event, Work};
    let app = LiveHarness::new_mode(true);
    app.prepare_main();
    click(&app.ui, "Update to 5.9");
    assert!(matches!(app.work.try_recv().unwrap(), Work::Update { .. }));
    app.send(Event::WorkerFailed("worker ended before progress".into()));
    assert_eq!(app.ui.get_state().page, Page::Failed);
    assert!(!app.ui.get_primary_enabled());
    assert!(!app.ui.get_state().can_choose_package);
    app.ui.invoke_primary_action();
    app.ui.invoke_inspect_controller();
    assert!(app.work.try_recv().is_err());
}

fn attached_in_main_mode(generation: u64) -> live_ui::DetectionEvent {
    use gulikit_updater::updater::Attachment;
    let initial = Attachment::from(&live_fixtures::inspection().target);
    live_ui::DetectionEvent::Attached(gulikit_ui::live::DetectedController {
        component: Component::Main,
        attachment: Attachment {
            generation,
            ..initial
        },
    })
}

#[test]
fn desktop_auto_detects_plugged_in_controller_and_handles_disconnect() {
    use gulikit_ui::live::{Event, Work};
    let app = LiveHarness::new();
    assert_eq!(app.ui.get_state().page, Page::Connect);
    assert!(app.work.try_recv().is_err());
    app.detect(attached_in_main_mode(7));
    assert!(matches!(
        app.work.try_recv().unwrap(),
        Work::Inspect {
            component: Component::Main,
            confirmed: false,
            ..
        }
    ));
    app.send(Event::Inspected(live_fixtures::inspection()));
    assert_eq!(app.ui.get_state().page, Page::Ready);
    assert!(app.ui.get_state().connected);
    app.detect(live_ui::DetectionEvent::Detached);
    assert_eq!(app.ui.get_state().page, Page::Connect);
    assert!(!app.ui.get_state().connected);
}

#[test]
fn desktop_auto_verifies_when_restarted_controller_reappears() {
    use gulikit_core::update::Outcome;
    use gulikit_ui::live::{Event, Work};
    let app = LiveHarness::new_mode(true);
    app.prepare_main();
    click(&app.ui, "Update to 5.9");
    assert!(matches!(app.work.try_recv().unwrap(), Work::Update { .. }));
    app.send(Event::Transferred {
        record: "attempt.jsonl".into(),
        result: live_fixtures::attempt(Outcome::TransferCompletedAwaitingVerification),
    });
    assert_eq!(app.ui.get_state().page, Page::Restart);
    // Reconnecting with a fresh generation automatically starts verification.
    app.detect(live_ui::DetectionEvent::Detached);
    app.detect(attached_in_main_mode(8));
    assert!(matches!(
        app.work.try_recv().unwrap(),
        Work::Verify {
            confirmed: true,
            same_controller: true,
            ..
        }
    ));
    app.send(Event::Verified(live_fixtures::readback(8, "5.9")));
    assert_eq!(app.ui.get_state().page, Page::Verified);
    assert_eq!(app.ui.get_state().main_version, "5.9");
}

/// Labels of the product rows currently listed.
fn listed(ui: &AppWindow) -> Vec<String> {
    ui.get_products()
        .iter()
        .map(|row| row.name.to_string())
        .collect()
}

fn catalog() -> &'static [gulikit_core::identity::CatalogEntry] {
    gulikit_core::identity::DeviceCatalog::shared().entries()
}

/// Nothing on the update page may need scrolling to reach.
fn above_actions(ui: &AppWindow, label: &str, context: &str) {
    let item = element(ui, label);
    let bottom = f64::from(item.absolute_position().y + item.size().height);
    let action = element(ui, &ui.get_primary_label());
    let limit = f64::from(action.absolute_position().y) - 12.;
    assert!(
        bottom <= limit,
        "{context}: {label} ends at {bottom}, limit {limit}"
    );
}

const SIZES: [(f32, f32); 2] = [(880., 640.), (1080., 720.)];

#[test]
fn category_filters_and_search_reach_every_catalog_product() {
    let app = LiveHarness::new();
    click(&app.ui, "Change device");
    assert_eq!(app.ui.get_panel(), Panel::Picker);
    assert_eq!(listed(&app.ui).len(), 22);
    let mut found = 0;
    for (filter, count) in [("Controllers", 18), ("Adapters", 3), ("Docks", 1)] {
        click(&app.ui, filter);
        assert_eq!(listed(&app.ui).len(), count, "{filter}");
        found += count;
    }
    assert_eq!(found, 22);
    click(&app.ui, "All");
    assert_eq!(listed(&app.ui).len(), 22);

    ElementHandle::find_by_accessible_label(&app.ui, "Search products")
        .find(|item| {
            item.accessible_role() == Some(i_slint_backend_testing::AccessibleRole::TextInput)
        })
        .unwrap()
        .mock_single_click(PointerEventButton::Left);
    key(&app.ui, "pc05");
    assert_eq!(listed(&app.ui), ["Hyperlink 2"]);
    key(&app.ui, "zz");
    assert_eq!(listed(&app.ui), [""; 0]);
    element(
        &app.ui,
        "No product matches. Clear the search or choose All.",
    );
    // Escape clears the search first, then closes the picker.
    key(&app.ui, slint::platform::Key::Escape);
    assert_eq!(listed(&app.ui).len(), 22);
    assert_eq!(app.ui.get_panel(), Panel::Picker);
    click(&app.ui, "KK3 Pro, NS38, untested");
    assert_eq!(app.ui.get_product().id, "ns38");
    assert_eq!(app.ui.get_panel(), Panel::Product);
    assert!(
        app.work.try_recv().is_err(),
        "browsing must not open a device"
    );
}

#[test]
fn every_product_gets_the_updater_and_only_untested_models_are_flagged() {
    let app = LiveHarness::new();
    for product in catalog() {
        app.ui.invoke_select_product(product.id.into());
        for size in SIZES {
            app.ui
                .window()
                .set_size(slint::LogicalSize::new(size.0, size.1));
            layout(&app.ui);
            let shown = app.ui.get_product();
            assert_eq!(shown.id, product.id);
            assert_eq!(
                app.ui.get_state().components.row_count(),
                product.components.len()
            );
            for component in app.ui.get_state().components.iter() {
                inside_window(
                    &app.ui,
                    &element(
                        &app.ui,
                        &format!("{}, {}", component.title, component.version),
                    ),
                );
            }
            for label in ["Inspect device", "Local ZIP…", "Activity log"] {
                let item = element(&app.ui, label);
                inside_window(&app.ui, &item);
                assert_eq!(item.accessible_enabled(), Some(true), "{}", product.id);
            }
            let hint = shown.connect_hint;
            above_actions(&app.ui, &hint, product.id);
            above_actions(&app.ui, "Local ZIP…", product.id);
            let verified = product.id == "ns39";
            assert_eq!(shown.verified, verified);
            assert_eq!(absent(&app.ui, "Untested"), verified);
            assert_eq!(absent(&app.ui, "Untested — at your own risk"), verified);
            assert_eq!(absent(&app.ui, "Hardware verified"), !verified);
        }
    }
    assert!(
        app.work.try_recv().is_err(),
        "selecting products must not open a device"
    );
}

#[test]
fn untested_products_enable_update_with_unknown_installed_or_local_version() {
    use gulikit_core::{identity::DeviceCatalog, version::VersionDecision};
    use gulikit_ui::live::Event;

    let app = LiveHarness::new();
    let cases = [
        ("ns38", Component::Main, "local", Some(Component::Main)),
        ("ns68", Component::Bluetooth, "05", Some(Component::Main)),
        ("pc05", Component::Main, "2.0", None),
        ("ns35", Component::Main, "00.00.7E.10", None),
    ];
    for (id, component, target_version, usb_mode) in cases {
        let usb_id = usb_mode.map(gulikit_platform::discovery::UsbIdentity::for_update_mode);
        let main_vol = true;
        app.ui.invoke_select_product(id.into());
        if component == Component::Bluetooth {
            app.ui.invoke_select_component(true);
        }
        layout(&app.ui);
        click(&app.ui, "Inspect device");
        assert!(matches!(
            app.work.try_recv().unwrap(),
            gulikit_ui::live::Work::Inspect {
                product,
                component: actual_component,
                ..
            } if product.id == id && actual_component == component
        ));
        let mut inspection = live_fixtures::inspection();
        inspection.component = component;
        inspection.installed_version = "unknown".into();
        inspection.decision = VersionDecision::Unknown;
        inspection.raw_version_bytes = Vec::new();
        inspection.target.usb = usb_id;
        inspection.target.main_volume_candidate = main_vol;
        inspection.target.bluetooth_transport_candidate = false;
        inspection.target.conflicting_model = false;
        app.send(Event::Inspected(inspection));
        assert_eq!(app.ui.get_state().page, Page::Ready, "{id}");
        assert_eq!(app.ui.get_state().installed, "unknown", "{id}");
        element(&app.ui, "Untested — at your own risk");

        click(&app.ui, "Local ZIP…");
        assert!(matches!(
            app.work.try_recv().unwrap(),
            gulikit_ui::live::Work::ChoosePackage {
                product,
                component: actual_component,
            } if product.id == id && actual_component == component
        ));
        let mut info = live_fixtures::package();
        info.product_id = Some(id.into());
        info.component = component;
        info.version = target_version.into();
        info.source_url = "local://untested".into();
        app.send(Event::Package {
            path: "untested-local.bin".into(),
            info,
        });
        assert_eq!(
            app.ui.get_state().can_update,
            gulikit_ui::backend::NATIVE_UPDATE_SUPPORTED,
            "{id}"
        );
        assert_eq!(
            app.ui.get_primary_enabled(),
            gulikit_ui::backend::NATIVE_UPDATE_SUPPORTED,
            "{id}"
        );
        assert_eq!(app.ui.get_state().target, target_version, "{id}");
        assert!(
            DeviceCatalog::shared().get(id).is_some(),
            "catalog lookup for {id}"
        );
    }

    // KK3 Max stays strict: unknown installed version must never enable Update.
    app.ui.invoke_select_product("ns39".into());
    layout(&app.ui);
    click(&app.ui, "Inspect device");
    let _ = app.work.try_recv().unwrap();
    let mut strict = live_fixtures::inspection();
    strict.installed_version = "unknown".into();
    strict.decision = VersionDecision::Unknown;
    strict.raw_version_bytes = Vec::new();
    app.send(Event::Inspected(strict));
    click(&app.ui, "Local ZIP…");
    let _ = app.work.try_recv().unwrap();
    app.send(Event::Package {
        path: "official.zip".into(),
        info: live_fixtures::package(),
    });
    assert!(!app.ui.get_state().can_update);
    assert!(!app.ui.get_primary_enabled());
}

#[test]
fn switching_products_never_carries_a_connection_or_package_across() {
    let app = LiveHarness::new();
    app.prepare_main();
    assert_eq!(app.ui.get_state().page, Page::Ready);
    let log = app.ui.get_state().log;

    app.ui.invoke_select_product("ns38".into());
    layout(&app.ui);
    let state = app.ui.get_state();
    assert_eq!(state.page, Page::Connect);
    assert!(!state.connected && !state.has_target && !state.has_installed);
    assert_eq!(state.main_version, "Not connected");
    assert!(!state.can_update);
    assert_eq!(state.log, log, "the session log covers every product");

    // The update-mode USB IDs are shared, so an attachment must not be read
    // automatically on behalf of an untested model.
    app.detect(attached_in_main_mode(9));
    assert!(app.work.try_recv().is_err());
    assert_eq!(app.ui.get_state().page, Page::Connect);

    app.ui.invoke_select_product("ns39".into());
    layout(&app.ui);
    let state = app.ui.get_state();
    assert_eq!(state.page, Page::Connect);
    assert!(!state.has_target && !state.can_update);
}

#[test]
fn products_stay_locked_from_transfer_until_verification_and_during_a_hold() {
    let mut demo = DemoHarness::new();
    let blocked = |demo: &DemoHarness, page| {
        assert_eq!(demo.app.ui.get_state().page, page);
        demo.app.ui.invoke_select_product("ns38".into());
        layout(&demo.app.ui);
        assert_eq!(demo.app.ui.get_product().id, "ns39");
        assert_eq!(demo.app.ui.get_state().page, page);
    };
    demo.prepare();
    demo.click("Update to 5.9");
    blocked(&demo, Page::Restart);
    element(&demo.app.ui, "Finish this update before changing products.");

    let mut demo = DemoHarness::new();
    demo.click("Demo controls");
    demo.click("Transfer failure");
    demo.choose_sample("Matching package");
    demo.click("Update to 5.9");
    blocked(&demo, Page::Failed);
    element(
        &demo.app.ui,
        "Products are locked during the recovery hold.",
    );
    assert!(!demo.app.ui.get_primary_enabled());
    for label in ["Done", "Inspect device", "Read version again"] {
        assert!(absent(&demo.app.ui, label), "{label}");
    }
    inside_window(&demo.app.ui, &element(&demo.app.ui, "View activity log"));

    let app = LiveHarness::new_mode(true);
    app.prepare_main();
    click(&app.ui, "Update to 5.9");
    assert_eq!(app.ui.get_state().page, Page::Writing);
    app.ui.invoke_select_product("ns38".into());
    layout(&app.ui);
    assert_eq!(app.ui.get_product().id, "ns39");
    inside_window(&app.ui, &element(&app.ui, "Cancel"));
}

#[test]
fn every_product_completes_the_simulated_update_without_leaving_the_window() {
    for product in catalog() {
        let mut demo = DemoHarness::new();
        demo.render_progress = false;
        demo.app.ui.invoke_select_product(product.id.into());
        layout(&demo.app.ui);
        demo.prepare();
        let state = demo.app.ui.get_state();
        assert_eq!(state.page, Page::Ready, "{}", product.id);
        assert!(state.can_update, "{}", product.id);
        let update = demo.app.ui.get_primary_label();
        inside_window(&demo.app.ui, &element(&demo.app.ui, &update));
        demo.click(&update);
        assert_eq!(demo.app.ui.get_state().page, Page::Restart);
        let expected_hint = if product.id == "ns35" {
            "The vendor dock updater polls the version automatically over USB EP0."
        } else {
            "Then choose Check version."
        };
        above_actions(&demo.app.ui, expected_hint, product.id);
        let notice = demo.app.ui.get_state().notice;
        above_actions(&demo.app.ui, &notice, product.id);
        demo.click("Check version");
        assert_eq!(demo.app.ui.get_state().page, Page::Verified);
        assert_eq!(demo.app.ui.get_state().installed, state.target);
    }
}

#[test]
fn usb_identification_states_what_it_knows_and_nothing_more() {
    use gulikit_ui::demo::{UsbSample, usb_sample};
    let app = LiveHarness::new();
    element(&app.ui, "Looking for connected devices…");
    app.scan(usb_sample(UsbSample::None));
    element(&app.ui, "No GuliKit device found on USB.");

    // Exact evidence opens the product directly.
    app.scan(usb_sample(UsbSample::Identified));
    click(&app.ui, "KK3 Pro, identified, 0079:181c · normal mode");
    assert_eq!(app.ui.get_product().id, "ns38");
    assert_eq!(app.ui.get_panel(), Panel::Product);

    // A shared ID never names a model or changes the open product.
    app.scan(usb_sample(UsbSample::SharedId));
    assert_eq!(app.ui.get_product().id, "ns38");
    click(
        &app.ui,
        "GuliKit device, model not confirmed, 0079:181c · normal mode",
    );
    assert_eq!(app.ui.get_panel(), Panel::Device);
    let device = app.ui.get_opened_device();
    assert_eq!(device.evidence, Evidence::Shared);
    assert_eq!(device.candidates.row_count(), 18);
    for size in SIZES {
        app.ui
            .window()
            .set_size(slint::LogicalSize::new(size.0, size.1));
        layout(&app.ui);
        for row in device.candidates.iter() {
            let label = if row.code.is_empty() {
                format!("Choose {}", row.name)
            } else {
                format!("Choose {}, {}", row.name, row.code)
            };
            inside_window(&app.ui, &element(&app.ui, &label));
        }
    }
    click(&app.ui, "Choose KK3 Max, NS39");
    assert_eq!(app.ui.get_product().id, "ns39");
    assert_eq!(app.ui.get_panel(), Panel::Product);

    app.scan(usb_sample(UsbSample::Conflicting));
    click(
        &app.ui,
        "Conflicting device, conflicting evidence, 8087:1024 · update mode",
    );
    assert_eq!(app.ui.get_opened_device().evidence, Evidence::Conflicting);
    element(&app.ui, "The USB evidence contradicts itself");

    // Losing the attachment closes its chooser.
    app.scan(usb_sample(UsbSample::None));
    assert_eq!(app.ui.get_panel(), Panel::Product);
    app.scan(usb_sample(UsbSample::TwoDevices));
    assert_eq!(app.ui.get_attached().row_count(), 2);
    assert!(
        app.work.try_recv().is_err(),
        "identification never opens a device"
    );
}

#[test]
fn guide_text_stays_inside_the_page_for_every_product() {
    let app = LiveHarness::new();
    // Tall enough that nothing is scrolled out of view.
    app.ui
        .window()
        .set_size(slint::LogicalSize::new(880., 2000.));
    for product in catalog() {
        app.ui.invoke_select_product(product.id.into());
        app.ui.set_tab(Tab::Guide);
        layout(&app.ui);
        let shown = app.ui.get_product();
        for note in shown
            .usb
            .iter()
            .map(|pattern| pattern.note)
            .chain(shown.components.iter().map(|part| part.notes))
            .filter(|note| !note.is_empty())
        {
            let item = element(&app.ui, &note);
            let right = item.absolute_position().x + item.size().width;
            assert!(right <= 880. - 20., "{}: {note}", product.id);
        }
        app.ui.set_tab(Tab::Update);
    }
}

#[test]
fn escape_and_close_return_from_the_log_and_demo_controls() {
    let demo = DemoHarness::new();
    for (open, close, panel) in [
        ("Activity log", "Close log", Panel::Log),
        ("Demo controls", "Close demo controls", Panel::Demo),
    ] {
        click(&demo.app.ui, open);
        assert_eq!(demo.app.ui.get_panel(), panel);
        inside_window(&demo.app.ui, &element(&demo.app.ui, close));
        key(&demo.app.ui, slint::platform::Key::Escape);
        assert_eq!(demo.app.ui.get_panel(), Panel::Product);
        click(&demo.app.ui, open);
        click(&demo.app.ui, close);
        assert_eq!(demo.app.ui.get_panel(), Panel::Product);
    }
}
