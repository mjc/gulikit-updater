use super::{
    AppWindow, Page, Palette, Panel, Tab,
    workspace_ui::{self, DeviceAccess, sync},
};
use gulikit_core::{identity::ProductCategory, package::Component, update::Progress};
use gulikit_ui::{
    Page as ModelPage,
    archive::{ArchiveBrowser, ArchiveEvent, ArchiveView, cache_directory},
    archive_package::DownloadInspection,
    backend::{NATIVE_UPDATE_SUPPORTED, NATIVE_UPDATE_UNAVAILABLE},
    live::{DetectedController, Event, LiveApp, Work},
    products::{self, CategoryFilter, Evidence, ProductBrowser, ScanOutcome},
    scan::UsbScanner,
};
use slint::ComponentHandle;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, Sender, TryRecvError},
    },
    time::Duration,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "windows", test)),
    expect(
        dead_code,
        reason = "Only native watchers (macOS/Linux/Windows) and tests emit passive USB detection events."
    )
)]
pub(super) enum DetectionEvent {
    Attached(DetectedController),
    Detached,
}

impl DetectionEvent {
    const fn as_option(self) -> Option<DetectedController> {
        match self {
            Self::Attached(controller) => Some(controller),
            Self::Detached => None,
        }
    }
}

struct AutoDetector {
    events: Option<Receiver<DetectionEvent>>,
    allowed: Arc<AtomicBool>,
    force_rescan: Arc<AtomicBool>,
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    stop: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    handle: Option<std::thread::JoinHandle<()>>,
}

impl AutoDetector {
    fn disabled() -> Self {
        Self {
            events: None,
            allowed: Arc::new(AtomicBool::new(false)),
            force_rescan: Arc::new(AtomicBool::new(false)),
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            stop: Arc::new((std::sync::Mutex::new(true), std::sync::Condvar::new())),
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            handle: None,
        }
    }

    #[cfg(test)]
    fn from_receiver(events: Receiver<DetectionEvent>) -> Self {
        Self {
            events: Some(events),
            allowed: Arc::new(AtomicBool::new(true)),
            force_rescan: Arc::new(AtomicBool::new(false)),
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            stop: Arc::new((std::sync::Mutex::new(true), std::sync::Condvar::new())),
            #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
            handle: None,
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    fn spawn_native() -> Self {
        let (sender, receiver) = std::sync::mpsc::channel();
        let allowed = Arc::new(AtomicBool::new(true));
        let force_rescan = Arc::new(AtomicBool::new(false));
        let stop = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let thread_allowed = allowed.clone();
        let thread_rescan = force_rescan.clone();
        let thread_stop = stop.clone();
        let handle = std::thread::Builder::new()
            .name("gulikit-usb-detect".into())
            .spawn(move || {
                #[cfg(target_os = "macos")]
                watch_macos_usb(&sender, &thread_allowed, &thread_rescan, &thread_stop);
                #[cfg(target_os = "linux")]
                watch_linux_usb(&sender, &thread_allowed, &thread_rescan, &thread_stop);
                #[cfg(target_os = "windows")]
                watch_windows_usb(&sender, &thread_allowed, &thread_rescan, &thread_stop);
            })
            .ok();
        Self {
            events: handle.as_ref().map(|_| receiver),
            allowed,
            force_rescan,
            stop,
            handle,
        }
    }

    fn set_allowed(&self, allowed: bool) {
        self.allowed.store(allowed, Ordering::Release);
    }

    fn rescan(&self) {
        self.force_rescan.store(true, Ordering::Release);
    }

    fn try_recv(&self) -> Option<DetectionEvent> {
        self.events.as_ref()?.try_recv().ok()
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
impl Drop for AutoDetector {
    fn drop(&mut self) {
        let (lock, signal) = &*self.stop;
        *lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
        signal.notify_all();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows", test))]
fn apply_auto_detect_snapshot(
    snapshot: gulikit_platform::discovery::AutoDetectSnapshot,
    sender: &Sender<DetectionEvent>,
    mounting_retries: &mut u8,
    last_sent: &mut Option<DetectionEvent>,
) -> bool {
    use gulikit_platform::discovery::AutoDetectSnapshot;

    match snapshot {
        AutoDetectSnapshot::None => {
            *mounting_retries = 0;
            if *last_sent != Some(DetectionEvent::Detached) {
                *last_sent = Some(DetectionEvent::Detached);
                if sender.send(DetectionEvent::Detached).is_err() {
                    return false;
                }
            }
        }
        AutoDetectSnapshot::MountingMain => {
            *mounting_retries = if *mounting_retries == 0 {
                25
            } else {
                *mounting_retries - 1
            };
        }
        AutoDetectSnapshot::Ready(attachment) => {
            *mounting_retries = 0;
            let detected = DetectionEvent::Attached(DetectedController {
                component: attachment.component,
                attachment: gulikit_updater::updater::Attachment {
                    ancestor: attachment.ancestor,
                    generation: attachment.generation,
                },
            });
            if *last_sent != Some(detected) {
                *last_sent = Some(detected);
                if sender.send(detected).is_err() {
                    return false;
                }
            }
        }
        AutoDetectSnapshot::Ambiguous => {
            *mounting_retries = 0;
        }
    }
    true
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn wait_stop(stop: &(std::sync::Mutex<bool>, std::sync::Condvar), delay: Duration) -> bool {
    let (lock, signal) = stop;
    let guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *guard {
        return true;
    }
    let (guard, _) = signal
        .wait_timeout(guard, delay)
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard
}

#[cfg(target_os = "macos")]
fn watch_macos_usb(
    sender: &Sender<DetectionEvent>,
    allowed: &AtomicBool,
    force_rescan: &AtomicBool,
    stop: &(std::sync::Mutex<bool>, std::sync::Condvar),
) {
    let watch = gulikit_platform::macos::TopologyWatch::open().ok();
    let mut last_epoch: Option<u64> = None;
    let mut mounting_retries = 0_u8;
    let mut last_sent: Option<DetectionEvent> = None;
    let mut was_allowed = false;

    loop {
        if allowed.load(Ordering::Acquire) {
            let rescan = force_rescan.swap(false, Ordering::AcqRel);
            if !was_allowed || rescan {
                was_allowed = true;
                last_epoch = None;
                last_sent = None;
                mounting_retries = 0;
            }
            let current_epoch = watch
                .as_ref()
                .map(gulikit_platform::macos::TopologyWatch::epoch);
            let should_scan = match (last_epoch, current_epoch) {
                (None, _) | (Some(_), None) => true,
                (Some(previous), Some(current)) => previous != current || mounting_retries > 0,
            };
            if should_scan {
                last_epoch = current_epoch;
                if let Ok(snapshot) = gulikit_platform::macos::discover()
                    && !apply_auto_detect_snapshot(
                        snapshot.auto_detect(),
                        sender,
                        &mut mounting_retries,
                        &mut last_sent,
                    )
                {
                    return;
                }
            }
        } else {
            was_allowed = false;
        }
        let delay = if mounting_retries > 0 {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(200)
        };
        if wait_stop(stop, delay) {
            return;
        }
    }
}

#[cfg(target_os = "linux")]
fn watch_linux_usb(
    sender: &Sender<DetectionEvent>,
    allowed: &AtomicBool,
    force_rescan: &AtomicBool,
    stop: &(std::sync::Mutex<bool>, std::sync::Condvar),
) {
    let mut mounting_retries = 0_u8;
    let mut last_sent: Option<DetectionEvent> = None;
    let mut was_allowed = false;

    loop {
        if allowed.load(Ordering::Acquire) {
            let rescan = force_rescan.swap(false, Ordering::AcqRel);
            if !was_allowed || rescan {
                was_allowed = true;
                last_sent = None;
                mounting_retries = 0;
            }
            if let Ok(snapshot) = gulikit_platform::linux_sysfs::discover()
                && !apply_auto_detect_snapshot(
                    snapshot.auto_detect(),
                    sender,
                    &mut mounting_retries,
                    &mut last_sent,
                )
            {
                return;
            }
        } else {
            was_allowed = false;
        }
        let delay = if mounting_retries > 0 {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(500)
        };
        if wait_stop(stop, delay) {
            return;
        }
    }
}

#[cfg(target_os = "windows")]
fn watch_windows_usb(
    sender: &Sender<DetectionEvent>,
    allowed: &AtomicBool,
    force_rescan: &AtomicBool,
    stop: &(std::sync::Mutex<bool>, std::sync::Condvar),
) {
    let mut mounting_retries = 0_u8;
    let mut last_sent: Option<DetectionEvent> = None;
    let mut was_allowed = false;

    loop {
        if allowed.load(Ordering::Acquire) {
            let rescan = force_rescan.swap(false, Ordering::AcqRel);
            if !was_allowed || rescan {
                was_allowed = true;
                last_sent = None;
                mounting_retries = 0;
            }
            if let Ok(snapshot) = gulikit_platform::windows::discover()
                && !apply_auto_detect_snapshot(
                    snapshot.auto_detect(),
                    sender,
                    &mut mounting_retries,
                    &mut last_sent,
                )
            {
                return;
            }
        } else {
            was_allowed = false;
        }
        let delay = if mounting_retries > 0 {
            Duration::from_millis(250)
        } else {
            Duration::from_millis(500)
        };
        if wait_stop(stop, delay) {
            return;
        }
    }
}

struct Driver {
    app: LiveApp,
    archive: ArchiveBrowser,
    auto_detect: AutoDetector,
    browser: ProductBrowser,
    scanner: UsbScanner,
    scanning: bool,
    demo: bool,
    presented_page: ModelPage,
    auto_select_latest: bool,
    auto_selected_key: Option<(Component, String)>,
    requests: Sender<Work>,
    cancelled: Arc<AtomicBool>,
}

impl Driver {
    fn sync_auto_detect_gate(&self) {
        self.auto_detect.set_allowed(self.app.can_auto_detect());
        self.scanner.set_paused(self.app.is_busy());
    }

    fn device_access(&self) -> DeviceAccess {
        if !self.demo
            && products::is_hardware_verified(self.app.product())
            && self.auto_detect.events.is_some()
        {
            DeviceAccess::Automatic
        } else {
            DeviceAccess::OnRequest
        }
    }

    /// Make a catalog product active. Returns `false` while the current one is locked.
    fn select_product(&mut self, id: &str) -> bool {
        let Some(product) = gulikit_core::identity::DeviceCatalog::shared().get(id) else {
            return false;
        };
        if self.app.product() != product {
            if self.archive.is_busy() || !self.app.select_product(product) {
                return false;
            }
            self.auto_selected_key = None;
            self.archive.set_product(product, self.app.view().component);
        }
        self.browser.close();
        true
    }

    fn receive_scan(&mut self) -> bool {
        let Some(outcome) = self.scanner.latest() else {
            return false;
        };
        self.scanning = false;
        self.browser.accept_scan(outcome);
        true
    }

    fn maybe_auto_select_latest(&mut self) -> bool {
        if !self.auto_select_latest || self.archive.is_busy() || self.app.has_selected_package() {
            return false;
        }
        let view = self.app.view();
        if !view.connected || !view.can_choose_package {
            return false;
        }
        let Some(record) = self.archive.selected_record() else {
            return false;
        };
        let key = (view.component, record.path().to_owned());
        if self.auto_selected_key.as_ref() == Some(&key) {
            return false;
        }
        self.auto_selected_key = Some(key);
        self.archive.download();
        true
    }

    fn receive_auto_detect(&mut self) -> bool {
        let mut latest = None;
        while let Some(observation) = self.auto_detect.try_recv() {
            latest = Some(observation);
        }
        // Observations queued before the gate closed are stale; reopening it rescans.
        let Some(observation) = latest.filter(|_| self.app.can_auto_detect()) else {
            return false;
        };
        let previous = {
            let view = self.app.view();
            (view.component, view.connected, view.page)
        };
        if let Some(work) = self.app.detect_controller(observation.as_option()) {
            let current_component = self.app.view().component;
            if current_component != previous.0 {
                self.archive.set_component(current_component);
            }
            self.cancelled.store(false, Ordering::Release);
            if self.requests.send(work).is_err() {
                self.app.accept(Event::Error(
                    "Updater worker ended. Restart the application.".into(),
                ));
            }
            return true;
        }
        let view = self.app.view();
        (view.component, view.connected, view.page) != previous
    }

    fn receive_events(&mut self, events: &Receiver<Event>) -> bool {
        let mut changed = false;
        loop {
            match events.try_recv() {
                Ok(event) => {
                    self.app.accept(event);
                    changed = true;
                }
                Err(TryRecvError::Empty) => return changed,
                Err(TryRecvError::Disconnected) => {
                    if self.app.is_busy() {
                        self.app.accept(Event::WorkerFailed(
                            "Updater worker ended. Inspect the operation record.".into(),
                        ));
                        changed = true;
                    }
                    return changed;
                }
            }
        }
    }

    fn receive_archive_events(&mut self, events: &Receiver<ArchiveEvent>) -> (bool, bool) {
        let (changed, downloaded) = self.archive.receive(events);
        let mut selected_supported = false;
        for event in downloaded {
            let ArchiveEvent::Downloaded {
                path,
                record,
                inspection,
            } = event
            else {
                continue;
            };
            if self.archive.selected_path() != Some(record.path()) {
                self.archive.set_status("Download completed for a release that is no longer selected; no updater package was changed.");
                continue;
            }
            match inspection {
                Ok(DownloadInspection::Supported(info)) => {
                    if self.app.view().component == info.component
                        && self.app.use_downloaded_package(path.clone(), info)
                    {
                        selected_supported = true;
                        self.archive.set_status(format!(
                            "Downloaded and inspected {}. Cached at {}",
                            record.filename(),
                            path.display()
                        ));
                    } else {
                        self.archive.set_status(format!(
                            "Verified {} at {}. Choose it again when the updater is ready.",
                            record.filename(),
                            path.display()
                        ));
                    }
                }
                Ok(DownloadInspection::ArchivedOnly) => {
                    self.app.clear_selected_package();
                    let product = self.app.product();
                    let message = if products::is_hardware_verified(product) {
                        format!(
                            "Version {} is saved for reference, but the updater cannot flash this historical release. Saved at {}",
                            record.version(),
                            path.display()
                        )
                    } else {
                        format!(
                            "{name} {} downloaded and its hashes match, but this release uses an opaque Windows updater executable with no automatic parser. Saved at {} — supply a .bin or .zip firmware package instead.",
                            record.version(),
                            path.display(),
                            name = products::short_name(product),
                        )
                    };
                    self.app.set_selection_notice(message.as_str(), true);
                    self.archive.set_status(message);
                }
                Err(error) => {
                    let message = format!("Archive download could not be inspected: {error}");
                    self.app.set_selection_notice(&message, true);
                    self.archive.set_status(message);
                }
            }
        }
        (changed, selected_supported)
    }
}

/// Refresh product, device and guide data. Called when those inputs change, not for progress.
fn present_browser(ui: &AppWindow, driver: &Driver) {
    let view = driver.app.view();
    let mut rows = ui.get_products();
    sync(
        &mut rows,
        workspace_ui::product_rows(&driver.browser, view.product),
    );
    ui.set_products(rows);
    let mut attached = ui.get_attached();
    sync(&mut attached, workspace_ui::attached_rows(&driver.browser));
    ui.set_attached(attached);
    ui.set_attached_message(driver.browser.message().into());
    if let Some(opened) = driver.browser.opened() {
        ui.set_opened_device(workspace_ui::attached_view(
            opened,
            view.product,
            &driver.browser,
        ));
    } else if ui.get_panel() == Panel::Device {
        ui.set_panel(Panel::Product);
    }
    ui.set_product_filter(match driver.browser.filter() {
        CategoryFilter::All => 0,
        CategoryFilter::Only(ProductCategory::Controller) => 1,
        CategoryFilter::Only(ProductCategory::Adapter) => 2,
        CategoryFilter::Only(ProductCategory::Dock) => 3,
    });
    ui.set_product(workspace_ui::product_view(
        view.product,
        view.component,
        &driver.browser,
        driver.device_access(),
    ));
}

fn show_updater(ui: &AppWindow) {
    ui.set_panel(Panel::Product);
    ui.set_tab(Tab::Update);
}

fn present(ui: &AppWindow, driver: &mut Driver) {
    let page = driver.app.view().page;
    if page != driver.presented_page {
        driver.presented_page = page;
        // Transfer phases need their controls and safety guidance on screen.
        if !matches!(page, ModelPage::Connect | ModelPage::Ready) {
            show_updater(ui);
        }
    }
    let shown = ui.get_product();
    if shown.id != driver.app.product().id
        || ui.get_state().bluetooth != (driver.app.view().component == Component::Bluetooth)
    {
        present_browser(ui, driver);
    }
    ui.set_scanning(driver.scanning);
    ui.set_can_scan(driver.scanner.can_request() && !driver.app.is_busy());
    present_state(ui, &driver.app, &driver.archive);
}

fn present_state(ui: &AppWindow, app: &LiveApp, archive: &ArchiveBrowser) {
    let v = app.view();
    let can_update = v.can_update && (ui.get_demo_mode() || NATIVE_UPDATE_SUPPORTED);
    ui.set_primary_enabled(
        v.can_primary && !archive.is_busy() && (v.page != ModelPage::Ready || can_update),
    );
    let mut primary_label = ui.get_primary_label();
    update_text(&mut primary_label, &v.primary_label);
    ui.set_primary_label(primary_label);
    let component_name = products::component_spec(v.product, v.component)
        .map_or_else(String::new, |spec| {
            products::component_title(&spec.component)
        });
    let status = if v.busy && v.page != ModelPage::Writing {
        "Working…"
    } else {
        match v.page {
            ModelPage::Connect => "Not connected",
            ModelPage::Ready => "Connected",
            ModelPage::Writing => "Writing firmware",
            ModelPage::Restart => "Waiting for restart",
            ModelPage::Verified => "Version verified",
            ModelPage::Failed => "Recovery hold. Keep USB connected.",
        }
    };
    // Reuse Slint's shared string storage for unchanged fields during progress updates.
    let mut state = ui.get_state();
    state.page = match v.page {
        ModelPage::Connect => Page::Connect,
        ModelPage::Ready => Page::Ready,
        ModelPage::Writing => Page::Writing,
        ModelPage::Restart => Page::Restart,
        ModelPage::Verified => Page::Verified,
        ModelPage::Failed => Page::Failed,
    };
    state.bluetooth = v.component == Component::Bluetooth;
    update_text(&mut state.component_name, &component_name);
    sync(&mut state.components, workspace_ui::component_rows(&v));
    update_text(&mut state.main_version, v.main_version);
    update_text(&mut state.bt_version, v.bt_version);
    update_text(&mut state.installed, v.installed);
    update_text(&mut state.target, v.target);
    state.has_installed = v.has_installed;
    state.has_target = v.has_target;
    update_text(&mut state.filename, &v.filename);
    update_text(&mut state.payload, v.payload);
    update_text(&mut state.digest, v.digest);
    state.progress = progress_fraction(v.progress);
    state.transfer_label = slint::format!(
        "{} / {} bytes confirmed",
        v.progress.confirmed,
        v.progress.total
    );
    state.can_update = can_update;
    state.is_downgrade = v.is_downgrade;
    state.can_allow_downgrade = v.can_allow_downgrade && !archive.is_busy();
    state.is_reinstall = v.is_reinstall;
    state.can_reinstall =
        v.can_reinstall && !archive.is_busy() && (ui.get_demo_mode() || NATIVE_UPDATE_SUPPORTED);
    state.can_choose_package = v.can_choose_package;
    state.can_open_attempt = v.can_open_attempt && (ui.get_demo_mode() || NATIVE_UPDATE_SUPPORTED);
    state.can_switch_component = v.can_switch_component && !archive.is_busy();
    state.can_troubleshoot = v.can_troubleshoot;
    state.can_dismiss_verification = v.can_dismiss_verification;
    state.busy = v.busy;
    state.connected = v.connected;
    state.warning = v.warning || (v.can_update && !ui.get_demo_mode() && !NATIVE_UPDATE_SUPPORTED);
    let notice = if v.can_update && !ui.get_demo_mode() && !NATIVE_UPDATE_SUPPORTED {
        NATIVE_UPDATE_UNAVAILABLE
    } else {
        v.notice
    };
    update_text(&mut state.notice, notice);
    ui.set_allow_downgrade(v.allow_downgrade);
    update_text(&mut state.status, status);
    update_log(&mut state.log, v.log);
    present_archive(&mut state, &archive.view());
    ui.set_state(state);
}

fn present_archive(state: &mut super::ViewState, view: &ArchiveView) {
    update_text(&mut state.archive_status, &view.status);
    update_text(&mut state.archive_revision, &view.revision);
    sync(
        &mut state.archive_releases,
        view.releases
            .iter()
            .map(|value| value.as_str().into())
            .collect(),
    );
    state.archive_selected = view.selected;
    update_text(&mut state.archive_version, &view.version);
    update_text(&mut state.archive_changelog, &view.changelog);
    state.archive_failed = view.failed;
    state.archive_busy = view.busy;
    state.archive_refreshing = view.refreshing;
    state.archive_can_refresh = view.can_refresh;
    state.archive_can_download = view.can_download;
}

#[expect(
    clippy::cast_precision_loss,
    reason = "Slint renders an f32 fraction; the model and byte-count label retain exact usize counts."
)]
fn progress_fraction(progress: Progress) -> f32 {
    if progress.total == 0 {
        0.
    } else {
        progress.confirmed as f32 / progress.total as f32
    }
}

fn update_text(text: &mut slint::SharedString, value: &str) {
    if text.as_str() != value {
        *text = value.into();
    }
}

fn update_log(text: &mut slint::SharedString, entries: &[String]) {
    let remaining =
        entries
            .iter()
            .enumerate()
            .try_fold(text.as_str(), |remaining, (index, entry)| {
                let remaining = if index == 0 {
                    remaining
                } else {
                    remaining.strip_prefix("\n\n")?
                };
                remaining.strip_prefix(entry.as_str())
            });
    if remaining == Some("") {
        return;
    }
    let mut updated = slint::SharedString::new();
    for (index, entry) in entries.iter().enumerate() {
        if index != 0 {
            updated.push_str("\n\n");
        }
        updated.push_str(entry);
    }
    *text = updated;
}

fn act(
    ui: &slint::Weak<AppWindow>,
    driver: &Rc<RefCell<Driver>>,
    action: impl FnOnce(&mut LiveApp) -> Option<Work>,
) {
    if let Some(ui) = ui.upgrade() {
        let mut driver = driver.borrow_mut();
        if let Some(work) = action(&mut driver.app) {
            driver.cancelled.store(false, Ordering::Release);
            if driver.requests.send(work).is_err() {
                driver.app.accept(Event::Error(
                    "Updater worker ended. Restart the application.".into(),
                ));
            }
        }
        present(&ui, &mut driver);
        driver.sync_auto_detect_gate();
    }
}

/// Run `action`, then refresh both the updater and the product list.
fn browse(
    ui: &slint::Weak<AppWindow>,
    driver: &Rc<RefCell<Driver>>,
    action: impl FnOnce(&AppWindow, &mut Driver),
) {
    if let Some(ui) = ui.upgrade() {
        let mut driver = driver.borrow_mut();
        action(&ui, &mut driver);
        present_browser(&ui, &driver);
        present(&ui, &mut driver);
        driver.sync_auto_detect_gate();
    }
}

fn activate_product(ui: &AppWindow, driver: &mut Driver, id: &str) {
    if driver.select_product(id) {
        ui.set_details_open(false);
        show_updater(ui);
    }
}

fn bind_browser_actions(ui: &AppWindow, driver: &Rc<RefCell<Driver>>) {
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_select_product(move |id| {
            browse(&weak, &driver, |ui, driver| {
                activate_product(ui, driver, &id);
            });
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_select_attached(move |key| {
            let Ok(ancestor) = key.parse() else {
                return;
            };
            browse(&weak, &driver, |ui, driver| {
                let Some(attached) = driver.browser.open(ancestor) else {
                    return;
                };
                if let (Evidence::Identified, [product]) =
                    (attached.evidence, attached.candidates.as_slice())
                {
                    let id = product.id;
                    activate_product(ui, driver, id);
                    driver.browser.close();
                } else {
                    ui.set_panel(Panel::Device);
                }
            });
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_select_filter(move |index| {
            let filter = match index {
                1 => CategoryFilter::Only(ProductCategory::Controller),
                2 => CategoryFilter::Only(ProductCategory::Adapter),
                3 => CategoryFilter::Only(ProductCategory::Dock),
                _ => CategoryFilter::All,
            };
            browse(&weak, &driver, |_, driver| {
                driver.browser.set_filter(filter);
            });
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_search_products(move |query| {
            browse(&weak, &driver, |_, driver| driver.browser.set_query(&query));
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_scan_usb(move || {
            browse(&weak, &driver, |_, driver| {
                if !driver.app.is_busy() {
                    driver.scanning = driver.scanner.request();
                }
            });
        });
    }
}

fn bind_actions(ui: &AppWindow, driver: &Rc<RefCell<Driver>>, demo: bool) {
    bind_browser_actions(ui, driver);
    bind_archive_actions(ui, driver);
    bind_demo_actions(ui, driver, demo);
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_dismiss_verification(move || {
            act(&weak, &driver, |app| {
                app.dismiss_verification();
                None
            });
            driver.borrow().auto_detect.rescan();
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_set_allow_downgrade(move |allow| {
            let mut driver = driver.borrow_mut();
            driver.app.set_allow_downgrade(allow);
            if let Some(ui) = weak.upgrade() {
                present(&ui, &mut driver);
            }
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_reinstall_action(move || {
            act(&weak, &driver, |app| {
                if !demo && !NATIVE_UPDATE_SUPPORTED {
                    return None;
                }
                app.start_reinstall()
            });
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_primary_action(move || {
            act(&weak, &driver, |app| {
                if !demo && !NATIVE_UPDATE_SUPPORTED && app.can_update() {
                    return None;
                }
                app.primary()
            });
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_inspect_controller(move || act(&weak, &driver, LiveApp::connect));
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_select_component(move |bluetooth| {
            act(&weak, &driver, |app| {
                let component = if bluetooth {
                    Component::Bluetooth
                } else {
                    Component::Main
                };
                app.select_component(component)
            });
            let mut driver = driver.borrow_mut();
            let selected_component = if bluetooth {
                Component::Bluetooth
            } else {
                Component::Main
            };
            if driver.app.view().component == selected_component {
                if driver.archive.set_component(selected_component) {
                    driver.auto_selected_key = None;
                    driver.app.clear_selected_package();
                }
                if let Some(ui) = weak.upgrade() {
                    present(&ui, &mut driver);
                }
            }
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_choose_file(move || act(&weak, &driver, LiveApp::choose_package));
    }
    if demo || NATIVE_UPDATE_SUPPORTED {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_open_attempt(move || act(&weak, &driver, LiveApp::open_attempt));
    }
    {
        let driver = driver.clone();
        ui.on_cancel_operation(move || driver.borrow().cancelled.store(true, Ordering::Release));
    }
}

fn bind_archive_actions(ui: &AppWindow, driver: &Rc<RefCell<Driver>>) {
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_archive_refresh(move || {
            let mut driver = driver.borrow_mut();
            driver.archive.refresh();
            if let Some(ui) = weak.upgrade() {
                present(&ui, &mut driver);
            }
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_archive_select(move |label| {
            let mut driver = driver.borrow_mut();
            if driver.app.view().can_choose_package && driver.archive.select_label(label.as_str()) {
                driver.app.clear_selected_package();
                driver.auto_selected_key = driver
                    .archive
                    .selected_record()
                    .map(|record| (driver.app.view().component, record.path().to_owned()));
                driver.archive.download();
            }
            if let Some(ui) = weak.upgrade() {
                present(&ui, &mut driver);
            }
        });
    }
    {
        let (weak, driver) = (ui.as_weak(), driver.clone());
        ui.on_archive_download(move || {
            let mut driver = driver.borrow_mut();
            if driver.app.view().can_choose_package
                && !driver.archive.is_busy()
                && driver.archive.selected_record().is_some()
            {
                driver.app.clear_selected_package();
                driver.archive.download();
            }
            if let Some(ui) = weak.upgrade() {
                present(&ui, &mut driver);
            }
        });
    }
}

fn bind_demo_actions(ui: &AppWindow, driver: &Rc<RefCell<Driver>>, demo: bool) {
    if demo {
        use gulikit_ui::demo::{Profile, SamplePackage, UsbSample, usb_sample};
        let (weak, model) = (ui.as_weak(), driver.clone());
        ui.on_usb_selected(move |index| {
            let Ok(index) = usize::try_from(index) else {
                return;
            };
            if let Some(sample) = [
                UsbSample::None,
                UsbSample::Identified,
                UsbSample::SharedId,
                UsbSample::Conflicting,
                UsbSample::TwoDevices,
            ]
            .get(index)
            {
                browse(&weak, &model, |_, driver| {
                    driver
                        .browser
                        .accept_scan(ScanOutcome::Report(usb_sample(*sample)));
                });
            }
        });
        let (weak, model) = (ui.as_weak(), driver.clone());
        ui.on_select_package(move |index| {
            let Ok(index) = usize::try_from(index) else {
                return;
            };
            if let Some(sample) = [
                SamplePackage::Matching,
                SamplePackage::WrongModel,
                SamplePackage::WrongComponent,
                SamplePackage::LongFilename,
            ]
            .get(index)
            {
                act(&weak, &model, |app| app.choose_sample(*sample));
            }
        });
        let (weak, model) = (ui.as_weak(), driver.clone());
        ui.on_scenario_selected(move |index| {
            let Ok(index) = usize::try_from(index) else {
                return;
            };
            if let Some(profile) = [
                Profile::Normal,
                Profile::Current,
                Profile::Newer,
                Profile::IdentityFailure,
                Profile::TransferFailure,
                Profile::VerificationFailure,
                Profile::UnknownVersion,
            ]
            .get(index)
            {
                act(&weak, &model, |app| app.configure_demo(*profile));
            }
        });
    }
}

struct ModeOptions {
    demo: bool,
    archive: ArchiveBrowser,
    archive_events: Receiver<ArchiveEvent>,
    auto_detect: AutoDetector,
    scanner: UsbScanner,
    auto_select_latest: bool,
}

/// A scanner that never reports; demo results come from the demo controls.
fn silent_scanner() -> UsbScanner {
    UsbScanner::from_results(std::sync::mpsc::channel().1)
}

pub fn create_mode(
    requests: Sender<Work>,
    events: Receiver<Event>,
    cancelled: Arc<AtomicBool>,
    demo: bool,
) -> Result<(AppWindow, slint::Timer), slint::PlatformError> {
    let (archive, archive_events) = ArchiveBrowser::spawn(cache_directory(), !demo);
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    let auto_detect = if demo {
        AutoDetector::disabled()
    } else {
        AutoDetector::spawn_native()
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    let auto_detect = AutoDetector::disabled();
    create_mode_inner(
        requests,
        events,
        cancelled,
        ModeOptions {
            demo,
            archive,
            archive_events,
            auto_detect,
            scanner: if demo {
                silent_scanner()
            } else {
                UsbScanner::native()
            },
            auto_select_latest: !demo,
        },
    )
}

/// Injected inputs for headless tests; anything left out stays silent.
#[cfg(test)]
#[derive(Default)]
pub(super) struct TestInputs {
    pub demo: bool,
    pub archive: Option<(ArchiveBrowser, Receiver<ArchiveEvent>)>,
    pub auto_detect: Option<Receiver<DetectionEvent>>,
    pub scans: Option<Receiver<ScanOutcome>>,
}

#[cfg(test)]
pub(super) fn create_test_mode(
    requests: Sender<Work>,
    events: Receiver<Event>,
    cancelled: Arc<AtomicBool>,
    inputs: TestInputs,
) -> Result<(AppWindow, slint::Timer), slint::PlatformError> {
    let (archive, archive_events) = inputs
        .archive
        .unwrap_or_else(|| ArchiveBrowser::spawn(cache_directory(), false));
    create_mode_inner(
        requests,
        events,
        cancelled,
        ModeOptions {
            demo: inputs.demo,
            archive,
            archive_events,
            auto_detect: inputs
                .auto_detect
                .map_or_else(AutoDetector::disabled, AutoDetector::from_receiver),
            scanner: inputs
                .scans
                .map_or_else(silent_scanner, UsbScanner::from_results),
            auto_select_latest: false,
        },
    )
}

fn create_mode_inner(
    requests: Sender<Work>,
    events: Receiver<Event>,
    cancelled: Arc<AtomicBool>,
    options: ModeOptions,
) -> Result<(AppWindow, slint::Timer), slint::PlatformError> {
    let ModeOptions {
        demo,
        archive,
        archive_events,
        auto_detect,
        scanner,
        auto_select_latest,
    } = options;
    let ui = AppWindow::new()?;
    // Native widgets sit on the dark console.
    ui.global::<Palette>()
        .set_color_scheme(slint::language::ColorScheme::Dark);
    ui.set_demo_mode(demo);
    let mut browser = ProductBrowser::default();
    if demo {
        browser.accept_scan(ScanOutcome::Report(
            gulikit_core::identity::IdentificationReport::NoDevice,
        ));
    }
    let driver = Rc::new(RefCell::new(Driver {
        app: LiveApp::default(),
        archive,
        auto_detect,
        browser,
        scanning: scanner.can_request(),
        scanner,
        demo,
        presented_page: ModelPage::Connect,
        auto_select_latest,
        auto_selected_key: None,
        requests,
        cancelled,
    }));
    present_browser(&ui, &driver.borrow());
    present(&ui, &mut driver.borrow_mut());
    driver.borrow().sync_auto_detect_gate();
    bind_actions(&ui, &driver, demo);
    super::changelog_ui::bind(&ui);
    let closing = Rc::new(Cell::new(false));
    {
        let (driver, closing) = (driver.clone(), closing.clone());
        ui.window().on_close_requested(move || {
            if driver.borrow().app.is_busy() {
                closing.set(true);
                driver.borrow().cancelled.store(true, Ordering::Release);
                slint::CloseRequestResponse::KeepWindowShown
            } else {
                slint::CloseRequestResponse::HideWindow
            }
        });
    }
    let timer = slint::Timer::default();
    let weak = ui.as_weak();
    timer.start(
        slint::TimerMode::Repeated,
        Duration::from_millis(30),
        move || {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let mut driver = driver.borrow_mut();
            let op_changed = driver.receive_events(&events);
            let (archive_changed, _) = driver.receive_archive_events(&archive_events);
            let detected_changed = driver.receive_auto_detect();
            let suggested_changed = driver.maybe_auto_select_latest();
            let scan_changed = driver.receive_scan();
            if scan_changed {
                present_browser(&ui, &driver);
            }
            if op_changed
                || archive_changed
                || detected_changed
                || suggested_changed
                || scan_changed
            {
                present(&ui, &mut driver);
                driver.sync_auto_detect_gate();
            }
            if closing.get() && !driver.app.is_busy() {
                let _ = ui.hide();
            }
        },
    );
    Ok((ui, timer))
}

#[cfg(test)]
mod tests {
    use super::{DetectionEvent, apply_auto_detect_snapshot, update_log};
    use gulikit_core::package::Component;
    use gulikit_platform::discovery::{AutoDetectSnapshot, DetectedAttachment};
    use gulikit_ui::live::DetectedController;
    use gulikit_updater::updater::Attachment;

    #[test]
    fn auto_detect_snapshot_transitions_match_across_native_watchers() {
        let (sender, receiver) = std::sync::mpsc::channel();
        let mut retries = 0_u8;
        let mut last_sent = None;

        // None sends Detached once and deduplicates repeats.
        assert!(apply_auto_detect_snapshot(
            AutoDetectSnapshot::None,
            &sender,
            &mut retries,
            &mut last_sent,
        ));
        assert!(apply_auto_detect_snapshot(
            AutoDetectSnapshot::None,
            &sender,
            &mut retries,
            &mut last_sent,
        ));
        assert_eq!(receiver.try_recv().unwrap(), DetectionEvent::Detached);
        assert!(receiver.try_recv().is_err());

        // MountingMain arms and decrements retry counter without emitting an event.
        assert!(apply_auto_detect_snapshot(
            AutoDetectSnapshot::MountingMain,
            &sender,
            &mut retries,
            &mut last_sent,
        ));
        assert_eq!(retries, 25);
        assert!(apply_auto_detect_snapshot(
            AutoDetectSnapshot::MountingMain,
            &sender,
            &mut retries,
            &mut last_sent,
        ));
        assert_eq!(retries, 24);
        assert!(receiver.try_recv().is_err());

        // Ready clears retries, emits Attached once, and deduplicates repeats.
        let attached = DetectedAttachment {
            component: Component::Main,
            ancestor: 7,
            generation: 9,
        };
        assert!(apply_auto_detect_snapshot(
            AutoDetectSnapshot::Ready(attached),
            &sender,
            &mut retries,
            &mut last_sent,
        ));
        assert_eq!(retries, 0);
        assert!(apply_auto_detect_snapshot(
            AutoDetectSnapshot::Ready(attached),
            &sender,
            &mut retries,
            &mut last_sent,
        ));
        assert_eq!(
            receiver.try_recv().unwrap(),
            DetectionEvent::Attached(DetectedController {
                component: Component::Main,
                attachment: Attachment {
                    ancestor: 7,
                    generation: 9,
                },
            })
        );
        assert!(receiver.try_recv().is_err());

        // Ambiguous clears retries without replacing last_sent.
        retries = 5;
        assert!(apply_auto_detect_snapshot(
            AutoDetectSnapshot::Ambiguous,
            &sender,
            &mut retries,
            &mut last_sent,
        ));
        assert_eq!(retries, 0);
        assert!(receiver.try_recv().is_err());

        // Dropped receiver stops the watcher cleanly.
        drop(receiver);
        assert!(!apply_auto_detect_snapshot(
            AutoDetectSnapshot::None,
            &sender,
            &mut retries,
            &mut last_sent,
        ));
    }

    #[test]
    fn log_rendering_preserves_entries_and_reuses_unchanged_storage() {
        let mut rendered = slint::SharedString::default();
        for entries in [
            vec![String::new()],
            vec![String::new(), String::new()],
            vec!["é 🚲\n\n嵌入".into(), String::new(), "tail\n".into()],
            (0..200).map(|i| format!("entry {i}\nline 2")).collect(),
            vec!["replacement".into()],
            vec![],
        ] {
            update_log(&mut rendered, &entries);
            assert_eq!(rendered, entries.join("\n\n"));
            let retained = rendered.clone();
            update_log(&mut rendered, &entries);
            assert_eq!(rendered.as_str().as_ptr(), retained.as_str().as_ptr());
        }
    }
}
