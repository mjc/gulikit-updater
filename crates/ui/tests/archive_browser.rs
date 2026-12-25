use gulikit_archive::{
    ArchiveSnapshot, Component as ArchiveComponent, FirmwareIndex, FirmwareMemberKind,
    ReleaseMetadata, ReleaseRecord,
    manifest::{HashTarget, PublishedHash},
};
use gulikit_core::package::{Component, VerifiedPackage, catalog};
use gulikit_ui::{
    archive::{ArchiveBrowser, ArchiveEvent, Request},
    archive_package::{DownloadInspection, inspect_download},
};
use std::{sync::atomic::AtomicBool, sync::mpsc};

const REVISION_1: &str = "0123456789abcdef0123456789abcdef01234567";
const REVISION_2: &str = "1123456789abcdef0123456789abcdef01234567";

fn record(
    component: ArchiveComponent,
    version: &str,
    filename: &str,
    bytes: &[u8],
) -> ReleaseRecord {
    let member = match component {
        ArchiveComponent::Base => "NS39_KK3_MAX.bin",
        ArchiveComponent::Bluetooth => "NS39_BT.exe",
    };
    ReleaseRecord::measure(
        ReleaseMetadata {
            product: "kk3-max".into(),
            member_kind: FirmwareMemberKind::Kk3,
            component,
            version: version.into(),
            filename: filename.into(),
            source_url: "https://example.com/release".into(),
            released_at: None,
            retrieved_at: None,
            retrieved_from: None,
            changelog: None,
            changelog_source_url: None,
            firmware_member: member.into(),
            published_hashes: Vec::new(),
        },
        bytes,
        b"measured firmware member",
        b"measured firmware payload",
    )
    .unwrap()
}

fn snapshot(revision: &str, records: Vec<ReleaseRecord>) -> ArchiveSnapshot {
    let mut index = FirmwareIndex::empty();
    for record in records {
        index.add(record).unwrap();
    }
    ArchiveSnapshot::from_parts(revision, &index.to_json().unwrap()).unwrap()
}

fn browser(snapshot: ArchiveSnapshot) -> (ArchiveBrowser, mpsc::Receiver<Request>) {
    let (request_tx, request_rx) = mpsc::channel();
    (
        ArchiveBrowser::from_snapshot(snapshot, request_tx),
        request_rx,
    )
}

#[test]
fn offline_refresh_failure_preserves_cached_snapshot_and_selection() {
    let original = snapshot(
        REVISION_1,
        vec![record(ArchiveComponent::Base, "5.8", "old.zip", b"old")],
    );
    let (mut browser, requests) = browser(original);
    let selected = browser.selected_path().unwrap().to_owned();

    browser.refresh();
    assert!(matches!(requests.try_recv(), Ok(Request::Refresh)));
    let (event_tx, event_rx) = mpsc::channel();
    event_tx
        .send(ArchiveEvent::Refreshed(Err("offline".into())))
        .unwrap();
    browser.receive(&event_rx);

    let view = browser.view();
    assert_eq!(view.revision, REVISION_1);
    assert_eq!(browser.selected_path(), Some(selected.as_str()));
    assert_eq!(view.releases.len(), 1);
    assert!(view.status.contains("showing cached releases"));
    assert!(
        view.details
            .contains("Full changelog · No release notes supplied.")
    );
    assert!(
        view.details
            .contains("Published checksum claims · None supplied.")
    );
}

#[test]
fn component_filter_keeps_distinct_same_version_archives_selectable() {
    let base_a = record(ArchiveComponent::Base, "5.9", "base-a.zip", b"base-a");
    let base_b = record(ArchiveComponent::Base, "5.9", "base-b.zip", b"base-b");
    let bluetooth = record(ArchiveComponent::Bluetooth, "5.9", "bt.zip", b"bt");
    let (mut browser, requests) = browser(snapshot(REVISION_1, vec![base_a, base_b, bluetooth]));

    assert_eq!(
        browser.view().releases,
        ["5.9 · base-a.zip", "5.9 · base-b.zip"]
    );
    assert!(browser.set_component(Component::Bluetooth));
    assert_eq!(browser.view().releases, ["5.9 · bt.zip"]);
    assert!(browser.set_component(Component::Main));
    assert_eq!(
        browser.view().releases,
        ["5.9 · base-a.zip", "5.9 · base-b.zip"]
    );
    assert!(browser.select(1));
    browser.download();
    let request = requests.try_recv().unwrap();
    let Request::Download {
        snapshot: selected_snapshot,
        path,
    } = request
    else {
        panic!("download must capture selected snapshot and path");
    };
    assert_eq!(selected_snapshot.revision(), REVISION_1);
    assert_eq!(path, "/kk3-max/base/v5.9/base-b.zip");

    assert!(!browser.set_component(Component::Bluetooth)); // Download is in flight.
}

#[test]
fn version_sort_orders_numeric_prefix_and_alpha_suffix() {
    let versions = ["3.5", "3.6", "3.6a", "3.10"];
    let records = versions
        .iter()
        .rev()
        .map(|version| {
            record(
                ArchiveComponent::Base,
                version,
                &format!("v{version}.zip"),
                version.as_bytes(),
            )
        })
        .collect();
    let (browser, _requests) = browser(snapshot(REVISION_1, records));

    assert_eq!(
        browser.view().releases,
        [
            "3.10 · v3.10.zip",
            "3.6a · v3.6a.zip",
            "3.6 · v3.6.zip",
            "3.5 · v3.5.zip"
        ]
    );
}

#[test]
fn details_preserve_full_changelog_and_separate_published_claims_from_measured_hashes() {
    let changelog = "A detailed release note. ".repeat(12);
    let record = ReleaseRecord::measure(
        ReleaseMetadata {
            product: "kk3-max".into(),
            member_kind: FirmwareMemberKind::Kk3,
            component: ArchiveComponent::Base,
            version: "5.9".into(),
            filename: "release.zip".into(),
            source_url: "https://example.com/release".into(),
            released_at: None,
            retrieved_at: None,
            retrieved_from: None,
            changelog: Some(changelog.clone()),
            changelog_source_url: Some("https://example.com/notes".into()),
            firmware_member: "firmware.bin".into(),
            published_hashes: vec![PublishedHash {
                target: HashTarget::Zip,
                algorithm: "MD5".into(),
                value: "b343ae3b747c660f0606f82bf6e90b0a".into(),
                source_url: "https://example.com/checksums".into(),
            }],
        },
        b"measured archive bytes",
        b"measured member bytes",
        b"measured payload bytes",
    )
    .unwrap();
    let (browser, _requests) = browser(snapshot(REVISION_1, vec![record]));
    let view = browser.view();

    assert!(view.changelog.ends_with('…'));
    assert!(
        view.details
            .contains(&format!("Full changelog · {changelog}"))
    );
    assert!(view.details.contains("Measured ZIP SHA-256 · "));
    assert!(view.details.contains(
        "Published checksum claim · original ZIP · MD5 · b343ae3b747c660f0606f82bf6e90b0a · source https://example.com/checksums"
    ));
}

#[test]
fn selected_download_is_pinned_and_background_refresh_cannot_replace_it() {
    let first = record(ArchiveComponent::Base, "5.9", "same.zip", b"revision one");
    let second = record(ArchiveComponent::Base, "5.9", "same.zip", b"revision two");
    let (mut browser, requests) = browser(snapshot(REVISION_1, vec![first]));
    browser.download();
    let request = requests.try_recv().unwrap();
    let Request::Download {
        snapshot: captured,
        path,
    } = request
    else {
        panic!("download must carry its selected snapshot");
    };
    assert_eq!(captured.revision(), REVISION_1);
    assert_eq!(
        captured.index().find(&path).unwrap().sha256(),
        record(ArchiveComponent::Base, "5.9", "same.zip", b"revision one").sha256()
    );

    let (event_tx, event_rx) = mpsc::channel();
    event_tx
        .send(ArchiveEvent::Refreshed(Ok(snapshot(
            REVISION_2,
            vec![second],
        ))))
        .unwrap();
    browser.receive(&event_rx);

    assert_eq!(browser.view().revision, REVISION_1);
    assert_eq!(browser.view().releases, ["5.9 · same.zip"]);
    assert_eq!(
        browser.selected_record().unwrap().sha256(),
        captured.index().find(&path).unwrap().sha256()
    );
}

#[test]
fn event_channel_disconnect_ends_refreshing_state() {
    let (mut browser, _requests) = browser(snapshot(
        REVISION_1,
        vec![record(ArchiveComponent::Base, "5.8", "old.zip", b"old")],
    ));
    browser.refresh();
    assert!(browser.view().refreshing);
    let (event_tx, event_rx) = mpsc::channel();
    drop(event_tx);

    let (changed, _) = browser.receive(&event_rx);
    assert!(changed);
    assert!(!browser.view().refreshing);
    assert!(browser.view().status.contains("worker stopped"));
    assert_eq!(browser.view().revision, REVISION_1);
}

#[test]
#[ignore = "downloads the published firmware branch and four original vendor ZIPs"]
fn published_compiled_releases_download_and_inspect_through_ui_bridge() {
    struct Offline;
    impl gulikit_archive::ArchiveFetcher for Offline {
        fn fetch(
            &self,
            _url: &str,
            _limit: usize,
            _cancelled: &AtomicBool,
        ) -> Result<Vec<u8>, gulikit_archive::RemoteError> {
            Err(gulikit_archive::RemoteError::Request(
                "unexpected network access during offline cache reuse".into(),
            ))
        }
    }
    let cache = tempfile::tempdir().unwrap();
    let client = gulikit_archive::ArchiveClient::new(cache.path().to_owned());
    let cancelled = AtomicBool::new(false);
    let snapshot = client.refresh(&cancelled).unwrap();

    for release in catalog() {
        let record = snapshot
            .index()
            .releases()
            .iter()
            .find(|record| record.sha256() == release.archive_sha256)
            .expect("compiled release is present in published archive");
        let archive = client
            .download(&snapshot, record.path(), &cancelled)
            .unwrap();
        let DownloadInspection::Supported(info) = inspect_download(&archive).unwrap() else {
            panic!("compiled release should be supported");
        };
        let bytes =
            gulikit_archive::read_verified_archive(archive.path(), archive.record()).unwrap();
        let parsed = VerifiedPackage::inspect_selected(
            &bytes,
            info.archive_selection.as_ref().expect("archive recipe"),
        )
        .unwrap();
        assert_eq!(info, *parsed.info());
        assert_eq!(info.version, release.version);
        assert_eq!(info.archive_sha256, release.archive_sha256);
    }

    let offline =
        gulikit_archive::ArchiveClient::with_fetcher(cache.path().to_owned(), Box::new(Offline));
    let cached = offline.load_cached().unwrap().unwrap();
    assert_eq!(cached.revision(), snapshot.revision());
    for release in catalog() {
        let record = cached
            .index()
            .releases()
            .iter()
            .find(|record| record.sha256() == release.archive_sha256)
            .unwrap();
        let archive = offline
            .download(&cached, record.path(), &cancelled)
            .unwrap();
        let DownloadInspection::Supported(info) = inspect_download(&archive).unwrap() else {
            panic!("cached compiled release should remain supported offline");
        };
        assert_eq!(info.archive_sha256, release.archive_sha256);
    }
}

/// Archive namespaces published on the firmware branch, in catalog order.
const PUBLISHED: [(&str, &str); 22] = [
    ("ns39", "kk3-max"),
    ("ns38", "kk3-pro"),
    ("ns37", "kk3-ns37"),
    ("ns09t", "kk2t"),
    ("kingkong-2", "kingkong2"),
    ("kingkong-2-pro", "kingkong2-pro"),
    ("zen-pro", "zen-pro"),
    ("kingkong-original", "kingkong"),
    ("kingkong-pro-original", "kingkong-pro"),
    ("ns68", "tt-pro"),
    ("ns69", "tt-max"),
    ("es", "es"),
    ("es-pro", "es-pro"),
    ("es-max", "es-max"),
    ("ns18", "elves"),
    ("ns19", "elves-pro"),
    ("ns58", "elves-2"),
    ("ns59", "elves-2-pro"),
    ("ns36", "goku-2"),
    ("pc05", "hyperlink-2-pc05"),
    ("kk3-hyperlink-adapter", "kk3-hyperlink-adapter"),
    ("ns35", "switch-2-dock-ns35"),
];

#[test]
fn every_catalog_product_lists_only_its_own_archived_releases() {
    use gulikit_core::identity::DeviceCatalog;
    let records = PUBLISHED
        .iter()
        .map(|(_, slug)| {
            let filename = format!("{slug}.zip");
            let mut metadata = record(ArchiveComponent::Base, "1.0", &filename, b"zip")
                .metadata()
                .clone();
            metadata.product = (*slug).into();
            if *slug != "kk3-max" {
                metadata.member_kind = FirmwareMemberKind::RawBinary;
            }
            ReleaseRecord::measure(metadata, slug.as_bytes(), b"member", b"member").unwrap()
        })
        .collect();
    let (mut browser, requests) = browser(snapshot(REVISION_1, records));
    let products = DeviceCatalog::shared().entries();
    assert_eq!(products.len(), PUBLISHED.len());
    // Start elsewhere so the first product is a real change too.
    browser.set_product(&products[1], Component::Main);
    for (product, (id, slug)) in products.iter().zip(PUBLISHED) {
        assert_eq!(product.id, id);
        assert!(browser.set_product(product, Component::Main));
        assert_eq!(
            browser.view().releases,
            [format!("1.0 · {slug}.zip")],
            "{id}"
        );
        // A component without releases falls back to the local file picker.
        assert!(browser.set_component(Component::Bluetooth));
        let view = browser.view();
        assert_eq!(view.releases, [""; 0]);
        assert!(view.status.contains("Choose a local ZIP"));
        assert!(browser.selected_path().is_none());
    }
    assert!(requests.try_recv().is_err(), "browsing never downloads");
}
