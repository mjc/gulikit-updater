//! One serialized worker for native dialogs, bounded package I/O and updater operations.
use crate::{
    live::{Event, Work},
    products::{self, Product},
};
use gulikit_core::package::{Component, Model, PackageInfo, VerifiedPackage};
use gulikit_updater::updater::{self, ReceiptIdentity, Reply, Request};
use std::{
    ops::ControlFlow,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread::{self, JoinHandle},
};

/// Native and demo devices execute requests on the same serialized worker.
pub trait Device {
    /// Execute one request and emit observations before its terminal event.
    ///
    /// # Errors
    /// Returns an error when the request is unsupported, its inputs are invalid,
    /// or the requested record, package, or device operation fails.
    fn run(
        &mut self,
        work: Work,
        cancelled: &AtomicBool,
        emit: &mut dyn FnMut(Event),
    ) -> Result<Event, String>;
}

#[derive(Default)]
pub struct NativeDevice {
    application: updater::InteractiveUpdater,
    record_directory: Option<PathBuf>,
}
impl NativeDevice {
    #[cfg(target_os = "macos")]
    #[must_use]
    pub fn with_receipt_owner(
        owner: Option<gulikit_platform::journal::ReceiptOwner>,
        record_directory: Option<PathBuf>,
    ) -> Self {
        Self {
            application: updater::InteractiveUpdater::with_receipt_owner(owner),
            record_directory,
        }
    }
}
pub const NATIVE_UPDATE_SUPPORTED: bool =
    gulikit_platform::host::Host::current().supports_native_updates();
pub const NATIVE_UPDATE_UNAVAILABLE: &str = "Native device updates currently support macOS only.";
impl Device for NativeDevice {
    fn run(
        &mut self,
        work: Work,
        cancelled: &AtomicBool,
        emit: &mut dyn FnMut(Event),
    ) -> Result<Event, String> {
        run_native(
            work,
            cancelled,
            emit,
            self.record_directory.as_deref(),
            &mut |request, cancelled, emit| {
                self.application.execute(
                    request,
                    &mut || cancelled.load(Ordering::Acquire),
                    &mut |progress| emit(Event::Progress(progress)),
                )
            },
        )
    }
}

pub struct Worker {
    pub requests: Sender<Work>,
    pub cancelled: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}
impl Worker {
    pub fn spawn(device: impl Device + Send + 'static) -> (Self, Receiver<Event>) {
        Self::spawn_with(move || device)
    }

    /// Construct thread-bound native resources on the worker that owns them.
    pub fn spawn_with<D: Device + 'static>(
        factory: impl FnOnce() -> D + Send + 'static,
    ) -> (Self, Receiver<Event>) {
        let (requests, work) = mpsc::channel();
        let (events, replies) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = cancelled.clone();
        let handle = thread::spawn(move || serve_requests(factory(), work, &events, &flag));
        (
            Self {
                requests,
                cancelled,
                handle: Some(handle),
            },
            replies,
        )
    }
}

fn serve_requests(
    mut device: impl Device,
    work: Receiver<Work>,
    events: &Sender<Event>,
    cancelled: &AtomicBool,
) {
    let mut emit = |event| {
        if events.send(event).is_err() {
            cancelled.store(true, Ordering::Release);
        }
    };
    let _ = work.into_iter().try_for_each(|request| {
        if let Work::Shutdown = request {
            return ControlFlow::Break(());
        }
        let event = run_catching_failure(&mut device, request, cancelled, &mut emit);
        emit(event);
        ControlFlow::Continue(())
    });
}

fn run_catching_failure(
    device: &mut impl Device,
    work: Work,
    cancelled: &AtomicBool,
    emit: &mut dyn FnMut(Event),
) -> Event {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        device.run(work, cancelled, emit)
    })) {
        Ok(Ok(event)) => event,
        Ok(Err(error)) => Event::Error(error),
        Err(_) => Event::WorkerFailed(
            "Updater worker failed. Inspect the operation record before continuing.".into(),
        ),
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.requests.send(Work::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Reading a selected archive never opens a device or runs the embedded executable.
///
/// # Errors
/// Returns an error if the path cannot be read within the package size limit or
/// the archive does not match a reviewed KK3 Max release for the requested component.
pub fn inspect_selected_package(path: &Path, component: Component) -> Result<Event, String> {
    inspect_selected_package_for_product(path, products::kk3_max(), component)
}

/// Inspect a selected local firmware package for any catalog product.
///
/// For KK3 Max (`ns39`), enforces the reviewed catalog checks unchanged.
/// For all other products, inspects `.zip` or raw `.bin` files via
/// [`gulikit_platform::inspect_untested_local_package`].
///
/// # Errors
/// Returns an error if the file cannot be read within the package size limit or
/// fails validation for the selected product and component.
pub fn inspect_selected_package_for_product(
    path: &Path,
    product: Product,
    component: Component,
) -> Result<Event, String> {
    let package = if product == products::kk3_max() {
        gulikit_platform::inspect_package(path, Model::Kk3Max, component)
    } else {
        gulikit_platform::inspect_untested_local_package(
            path,
            product.id,
            product.model_code,
            component,
        )
    }
    .map_err(|e| e.to_string())?;
    Ok(Event::Package {
        path: path.to_owned(),
        info: package.info().clone(),
    })
}

fn default_records_directory(explicit: Option<&Path>) -> Result<PathBuf, String> {
    let directory = if let Some(path) = explicit {
        path.to_owned()
    } else if let Some(path) = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        path.join("gulikit-updater/records")
    } else {
        #[cfg(target_os = "macos")]
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|home| home.join("Library/Application Support/gulikit-updater/records"));
        #[cfg(target_os = "windows")]
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|dir| dir.join("GuliKit/updater/records"));
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|home| home.join(".local/share/gulikit-updater/records"));
        base.ok_or_else(|| "Could not resolve a host directory for operation records.".to_owned())?
    };
    std::fs::create_dir_all(&directory)
        .map_err(|error| format!("Could not create operation records directory: {error}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700));
    }
    Ok(directory)
}

fn auto_record_path(initial_directory: Option<&Path>, kind: &str) -> Result<PathBuf, String> {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let directory = default_records_directory(initial_directory)?;
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis());
    let pid = std::process::id();
    for _ in 0..100 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = directory.join(format!("gulikit-{kind}-{millis}-{pid}-{seq}.jsonl"));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err("Could not allocate a unique host operation record path.".into())
}

fn vendor_usb_control_error(product: Product) -> String {
    format!(
        "{} uses USB EP0 control transfers (343C:0000 / 1F29:0000), not a mass-storage drive or Bluetooth SCSI updater. Mass-storage probing and flashing are refused so a connected GuliKit controller drive is never touched. Use the vendor dock updater instead.",
        product.display_name
    )
}

fn resolve_transport(
    product: Product,
    component: Component,
) -> Result<(&'static gulikit_core::identity::ComponentSpec, bool, bool), String> {
    let spec = products::component_spec(product, component).ok_or_else(|| {
        format!(
            "{} has no {component} firmware component.",
            product.display_name
        )
    })?;
    match spec.transport {
        gulikit_core::identity::UpdateTransport::VendorUsbControl => {
            Err(vendor_usb_control_error(product))
        }
        gulikit_core::identity::UpdateTransport::MassStorageVolume => Ok((
            spec,
            spec.allows_missing_version_file(),
            component == Component::Bluetooth,
        )),
        gulikit_core::identity::UpdateTransport::VendorScsiBot => Ok((spec, false, false)),
    }
}

fn run_native(
    work: Work,
    cancelled: &AtomicBool,
    emit: &mut dyn FnMut(Event),
    record_directory: Option<&Path>,
    perform: &mut impl FnMut(Request, &AtomicBool, &mut dyn FnMut(Event)) -> Result<Reply, String>,
) -> Result<Event, String> {
    if cancelled.load(Ordering::Acquire) {
        return Ok(Event::Cancelled);
    }
    match work {
        Work::ChoosePackage { product, component } => choose_package(product, component, cancelled),
        Work::OpenAttempt => open_attempt(record_directory),
        Work::Inspect {
            product,
            component,
            confirmed: _,
        } => {
            let (_spec, allow_missing_version_file, mass_storage_override) =
                resolve_transport(product, component)?;
            let confirm_ns39 = !products::is_hardware_verified(product);
            match perform(
                Request::Probe {
                    component,
                    confirm_ns39,
                    allow_missing_version_file,
                    mass_storage_override,
                    product_id: Some(product.id.to_owned()),
                },
                cancelled,
                emit,
            )? {
                Reply::Inspection(inspection) => Ok(Event::Inspected(inspection)),
                _ => Err("Unexpected inspection result".into()),
            }
        }
        Work::Update {
            product,
            path,
            component,
            attachment,
            confirmed,
            expected_package,
            policy,
        } => {
            if !NATIVE_UPDATE_SUPPORTED {
                return Err(NATIVE_UPDATE_UNAVAILABLE.into());
            }
            if expected_package.component != component {
                return Err("Package component changed since selection.".into());
            }
            update_selected(
                SelectedUpdate {
                    product,
                    path,
                    expected: expected_package,
                    attachment,
                    confirmed,
                    policy,
                },
                cancelled,
                emit,
                || auto_record_path(record_directory, "attempt").map(Some),
                perform,
            )
        }
        Work::Verify {
            attempt,
            confirmed: _,
            same_controller,
            expected_receipt,
        } => verify(
            attempt,
            same_controller,
            expected_receipt,
            cancelled,
            emit,
            record_directory,
            perform,
        ),
        Work::ConfigureDemo { .. } | Work::ChooseSample { .. } => {
            Err("Simulated device operations are unavailable in native mode.".into())
        }
        Work::Shutdown => Ok(Event::Cancelled),
    }
}

struct SelectedUpdate {
    product: Product,
    path: PathBuf,
    expected: PackageInfo,
    attachment: updater::Attachment,
    confirmed: bool,
    policy: gulikit_core::version::VersionPolicy,
}

fn prepare_selected_update(
    selection: &SelectedUpdate,
    spec: &gulikit_core::identity::ComponentSpec,
) -> Result<VerifiedPackage, String> {
    if !selection.confirmed {
        return Err("Inspect the controller before updating.".into());
    }
    let package = if let Some(archive_selection) = selection.expected.archive_selection.as_ref() {
        gulikit_platform::inspect_archive_package(&selection.path, archive_selection)
    } else if selection.product == products::kk3_max() {
        gulikit_platform::inspect_package(
            &selection.path,
            Model::Kk3Max,
            selection.expected.component,
        )
    } else {
        gulikit_platform::inspect_untested_local_package(
            &selection.path,
            selection.product.id,
            selection.product.model_code,
            selection.expected.component,
        )
    }
    .map_err(|error| error.to_string())?;
    if package.info() != &selection.expected {
        return Err("Firmware package changed since selection. Select and review it again.".into());
    }
    spec.check_firmware_filename(&selection.expected.member)?;
    Ok(package)
}

fn update_selected(
    selection: SelectedUpdate,
    cancelled: &AtomicBool,
    emit: &mut dyn FnMut(Event),
    choose_record: impl FnOnce() -> Result<Option<PathBuf>, String>,
    perform: impl FnOnce(Request, &AtomicBool, &mut dyn FnMut(Event)) -> Result<Reply, String>,
) -> Result<Event, String> {
    if cancelled.load(Ordering::Acquire) {
        return Ok(Event::Cancelled);
    }
    let (spec, allow_missing_version_file, mass_storage_override) =
        resolve_transport(selection.product, selection.expected.component)?;
    let package = prepare_selected_update(&selection, spec)?;
    let Some(record) = choose_record()? else {
        return Ok(Event::Cancelled);
    };
    if cancelled.load(Ordering::Acquire) {
        return Ok(Event::Cancelled);
    }
    let confirm_ns39 = !products::is_hardware_verified(selection.product);
    let reply = perform(
        Request::Update {
            archive: selection.path,
            package,
            confirm_ns39,
            record: record.clone(),
            expected_attachment: Some(selection.attachment),
            policy: selection.policy,
            allow_missing_version_file,
            mass_storage_override,
            product_id: Some(selection.product.id.to_owned()),
            product_model_code: selection.product.model_code.map(str::to_owned),
        },
        cancelled,
        emit,
    )?;
    match reply {
        Reply::Attempt(result) => Ok(Event::Transferred { record, result }),
        Reply::Uncertain { record, reason } => Ok(Event::WorkerFailed(format!(
            "{reason}\nRecord: {}\nKeep USB connected and leave the controller unchanged.",
            record.display()
        ))),
        _ => Ok(Event::WorkerFailed(format!(
            "Unexpected update result. Inspect the record: {}",
            record.display()
        ))),
    }
}

fn choose_package(
    product: Product,
    component: Component,
    cancelled: &AtomicBool,
) -> Result<Event, String> {
    let Some(path) = rfd::FileDialog::new()
        .set_title("Choose firmware package (.zip or .bin)")
        .add_filter("Firmware package", &["zip", "bin"])
        .pick_file()
    else {
        return Ok(Event::Cancelled);
    };
    if cancelled.load(Ordering::Acquire) {
        return Ok(Event::Cancelled);
    }
    inspect_selected_package_for_product(&path, product, component)
}

fn open_attempt(record_directory: Option<&Path>) -> Result<Event, String> {
    if !cfg!(target_os = "macos") {
        return Err("Native verification currently supports macOS only.".into());
    }
    let mut dialog = rfd::FileDialog::new()
        .set_title("Open an update record for fresh verification")
        .add_filter("Operation record", &["jsonl"]);
    if let Ok(directory) = default_records_directory(record_directory) {
        dialog = dialog.set_directory(directory);
    }
    let Some(path) = dialog.pick_file() else {
        return Ok(Event::Cancelled);
    };
    #[cfg(unix)]
    {
        let prior = updater::PriorAttempt::parse(&gulikit_platform::journal::read_attempt(&path)?)?;
        Ok(Event::Prior { path, prior })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err("Native verification currently supports macOS only.".into())
    }
}

fn verify(
    attempt: PathBuf,
    same_controller: bool,
    expected_receipt: ReceiptIdentity,
    cancelled: &AtomicBool,
    emit: &mut dyn FnMut(Event),
    record_directory: Option<&Path>,
    perform: &mut impl FnMut(Request, &AtomicBool, &mut dyn FnMut(Event)) -> Result<Reply, String>,
) -> Result<Event, String> {
    let record = auto_record_path(record_directory, "verify")?;
    if cancelled.load(Ordering::Acquire) {
        return Ok(Event::Cancelled);
    }
    match perform(
        Request::Verify {
            attempt,
            record,
            confirm_ns39: false,
            confirm_same_controller: same_controller,
            expected_receipt: Some(expected_receipt),
        },
        cancelled,
        emit,
    )? {
        Reply::Readback(result) => Ok(Event::Verified(result)),
        _ => Err("Unexpected verification result".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selection() -> SelectedUpdate {
        let release = gulikit_core::package::catalog()
            .iter()
            .find(|release| release.component == Component::Main)
            .unwrap();
        SelectedUpdate {
            product: products::kk3_max(),
            path: "missing.zip".into(),
            expected: PackageInfo {
                model: Model::Kk3Max,
                product_id: None,
                component: Component::Main,
                version: release.version.into(),
                payload_size: release.payload_size(),
                payload_sha256: release.payload_sha256().into(),
                archive_sha256: release.archive_sha256.into(),
                source_url: release.source_url.into(),
                member: release.member.into(),
                archive_selection: None,
            },
            attachment: updater::Attachment {
                ancestor: 42,
                generation: 7,
            },
            confirmed: true,
            policy: gulikit_core::version::VersionPolicy::UpgradeOnly,
        }
    }

    #[test]
    fn cancelled_or_unconfirmed_native_updates_never_open_the_picker_or_device() {
        let mut selected = selection();
        let event = update_selected(
            selected,
            &AtomicBool::new(true),
            &mut |_| panic!("no progress"),
            || panic!("no picker"),
            |_, _, _| panic!("no device"),
        )
        .unwrap();
        assert!(matches!(event, Event::Cancelled));
        selected = selection();
        selected.confirmed = false;
        let error = update_selected(
            selected,
            &AtomicBool::new(false),
            &mut |_| panic!("no progress"),
            || panic!("no picker"),
            |_, _, _| panic!("no device"),
        )
        .unwrap_err();
        assert!(error.contains("Inspect the controller"), "{error}");
    }

    fn original(component: Component) -> SelectedUpdate {
        let directory = std::env::var_os("GULIKIT_VENDOR_DIR").map_or_else(
            || {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("../../artifacts/vendor/kk3/packages")
            },
            PathBuf::from,
        );
        let archive = match component {
            Component::Main => "KK3_NS38_NS39_V5.9.zip",
            Component::Bluetooth => "NS38_NS39_BT_V3.24.zip",
        };
        let path = directory.join(archive);
        let package = gulikit_platform::inspect_package(&path, Model::Kk3Max, component)
            .expect("supply original archives with GULIKIT_VENDOR_DIR");
        SelectedUpdate {
            path,
            expected: package.info().clone(),
            ..selection()
        }
    }

    #[test]
    #[ignore = "requires original vendor archives in ignored cache"]
    fn native_selection_dispatches_both_components_with_bound_package_and_attachment() {
        for component in [Component::Main, Component::Bluetooth] {
            let selected = original(component);
            let expected = selected.expected.clone();
            let archive = selected.path.clone();
            let host = tempfile::tempdir().unwrap();
            let record = host.path().join("attempt.jsonl");
            let mut observed = Vec::new();
            let event = update_selected(
                selected,
                &AtomicBool::new(false),
                &mut |value| observed.push(value),
                || Ok(Some(record.clone())),
                |request, _, emit| {
                    let Request::Update {
                        archive: actual_archive,
                        package,
                        record: actual_record,
                        expected_attachment,
                        confirm_ns39,
                        policy,
                        allow_missing_version_file,
                        mass_storage_override,
                        ..
                    } = request
                    else {
                        panic!("update request");
                    };
                    assert!(!allow_missing_version_file);
                    assert!(!mass_storage_override);
                    assert_eq!(actual_archive, archive);
                    assert_eq!(package.info(), &expected);
                    assert_eq!(actual_record, record);
                    assert_eq!(
                        expected_attachment,
                        Some(updater::Attachment {
                            ancestor: 42,
                            generation: 7
                        })
                    );
                    assert!(!confirm_ns39, "native requests require USB identification");
                    assert_eq!(policy, gulikit_core::version::VersionPolicy::UpgradeOnly);
                    emit(Event::Progress(gulikit_core::update::Progress {
                        submitted: 512,
                        confirmed: 512,
                        total: expected.payload_size,
                    }));
                    Ok(Reply::Uncertain {
                        record: actual_record,
                        reason: "injected reporting failure".into(),
                    })
                },
            )
            .unwrap();
            assert!(
                matches!(observed.as_slice(), [Event::Progress(value)] if value.confirmed == 512)
            );
            assert!(
                matches!(event, Event::WorkerFailed(error) if error.contains("injected reporting failure") && error.contains("attempt.jsonl"))
            );
            assert!(
                !record.exists(),
                "the fake executor must never create a device record"
            );
        }
    }

    #[test]
    #[ignore = "requires original vendor archives in ignored cache"]
    fn changed_selection_and_picker_cancellation_never_dispatch_a_native_update() {
        let mut selected = original(Component::Bluetooth);
        selected.expected.version = "3.23".into();
        let error = update_selected(
            selected,
            &AtomicBool::new(false),
            &mut |_| panic!("no progress"),
            || panic!("changed package must not open picker"),
            |_, _, _| panic!("no device"),
        )
        .unwrap_err();
        assert!(error.contains("changed since selection"));
        let event = update_selected(
            original(Component::Main),
            &AtomicBool::new(false),
            &mut |_| panic!("no progress"),
            || Ok(None),
            |_, _, _| panic!("no device"),
        )
        .unwrap();
        assert!(matches!(event, Event::Cancelled));
        let cancelled = AtomicBool::new(false);
        let event = update_selected(
            original(Component::Main),
            &cancelled,
            &mut |_| panic!("no progress"),
            || {
                cancelled.store(true, Ordering::Release);
                Ok(Some("unused.jsonl".into()))
            },
            |_, _, _| panic!("no device"),
        )
        .unwrap();
        assert!(matches!(event, Event::Cancelled));
    }

    #[test]
    fn auto_record_path_allocates_distinct_jsonl_paths_inside_host_directory() {
        let directory = tempfile::tempdir().unwrap();
        let first = auto_record_path(Some(directory.path()), "attempt").unwrap();
        let second = auto_record_path(Some(directory.path()), "verify").unwrap();
        assert_eq!(first.parent(), Some(directory.path()));
        assert_eq!(second.parent(), Some(directory.path()));
        assert_ne!(first, second);
        assert_eq!(first.extension().and_then(|e| e.to_str()), Some("jsonl"));
        assert_eq!(second.extension().and_then(|e| e.to_str()), Some("jsonl"));
    }

    #[test]
    fn run_native_derives_transport_flags_from_component_spec_and_refuses_ns35() {
        let catalog = gulikit_core::identity::DeviceCatalog::shared();
        let ns35 = catalog.get("ns35").unwrap();
        let err = run_native(
            Work::Inspect {
                product: ns35,
                component: Component::Main,
                confirmed: false,
            },
            &AtomicBool::new(false),
            &mut |_| {},
            None,
            &mut |_, _, _| panic!("ns35 must never dispatch mass-storage probe"),
        )
        .unwrap_err();
        assert!(err.contains("Switch 2 Dock (NS35)"), "{err}");
        assert!(err.contains("EP0"), "{err}");
        assert!(err.contains("343C:0000"), "{err}");
        assert!(err.contains("1F29:0000"), "{err}");

        let target = gulikit_platform::discovery::NativeCandidate {
            ancestor: 1,
            generation: 1,
            main_volume_candidate: true,
            bluetooth_transport_candidate: false,
            observed_profile: true,
            conflicting_model: false,
            usb: None,
            storage_identities: vec![],
            disks: vec![],
            mount: None,
        };
        for (id, component, exp_confirm, exp_allow_missing, exp_msc_override) in [
            ("ns39", Component::Main, false, false, false),
            ("ns39", Component::Bluetooth, false, false, false),
            ("ns68", Component::Bluetooth, true, true, true),
            ("ns38", Component::Bluetooth, true, false, false),
            ("es", Component::Main, true, true, false),
        ] {
            let product = catalog.get(id).unwrap();
            let event = run_native(
                Work::Inspect {
                    product,
                    component,
                    confirmed: false,
                },
                &AtomicBool::new(false),
                &mut |_| {},
                None,
                &mut |request, _, _| {
                    let Request::Probe {
                        component: actual_component,
                        confirm_ns39,
                        allow_missing_version_file,
                        mass_storage_override,
                        product_id,
                    } = request
                    else {
                        panic!("expected Probe");
                    };
                    assert_eq!(actual_component, component, "{id}");
                    assert_eq!(confirm_ns39, exp_confirm, "{id}");
                    assert_eq!(allow_missing_version_file, exp_allow_missing, "{id}");
                    assert_eq!(mass_storage_override, exp_msc_override, "{id}");
                    assert_eq!(product_id.as_deref(), Some(id));
                    Ok(Reply::Inspection(updater::Inspection {
                        component,
                        installed_version: "unknown".into(),
                        decision: gulikit_core::version::VersionDecision::Unknown,
                        raw_version_bytes: vec![],
                        qualified_bot_lun: None,
                        cleanup_errors: vec![],
                        target: target.clone(),
                        identity_provenance: "test",
                    }))
                },
            )
            .unwrap();
            assert!(matches!(event, Event::Inspected(_)), "{id}");
        }
    }

    #[test]
    fn prepare_selected_update_enforces_component_filename_rule() {
        let dir = tempfile::tempdir().unwrap();
        let es = gulikit_core::identity::DeviceCatalog::shared()
            .get("es")
            .unwrap();
        let wrong_path = dir.path().join("ES_PRO_V4.6.bin");
        std::fs::write(&wrong_path, b"payload").unwrap();
        let err =
            inspect_selected_package_for_product(&wrong_path, es, Component::Main).unwrap_err();
        assert!(err.contains("es pro"), "{err}");

        let ok_path = dir.path().join("ES_V4.6.bin");
        std::fs::write(&ok_path, b"payload").unwrap();
        let Event::Package { info, .. } =
            inspect_selected_package_for_product(&ok_path, es, Component::Main).unwrap()
        else {
            panic!("expected Package");
        };
        let spec = products::component_spec(es, Component::Main).unwrap();
        assert!(
            prepare_selected_update(
                &SelectedUpdate {
                    product: es,
                    path: ok_path,
                    expected: info.clone(),
                    attachment: updater::Attachment {
                        ancestor: 1,
                        generation: 1,
                    },
                    confirmed: true,
                    policy: gulikit_core::version::VersionPolicy::UpgradeOnly,
                },
                spec,
            )
            .is_ok()
        );

        let err = prepare_selected_update(
            &SelectedUpdate {
                product: es,
                path: wrong_path,
                expected: PackageInfo {
                    member: "ES_PRO_V4.6.bin".into(),
                    ..info
                },
                attachment: updater::Attachment {
                    ancestor: 1,
                    generation: 1,
                },
                confirmed: true,
                policy: gulikit_core::version::VersionPolicy::UpgradeOnly,
            },
            spec,
        )
        .unwrap_err();
        assert!(err.contains("es pro"), "{err}");
    }
}
