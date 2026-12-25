//! Typed desktop updater state machine; no native I/O runs in this model.
use crate::{
    Page,
    products::{self, Product},
};
use gulikit_core::{
    identity::{ProductCategory, UpdateTransport},
    package::{Component, Model, PackageInfo},
    update::{Outcome, Progress, verify_restart},
    version::{VersionDecision, VersionPolicy},
};
use gulikit_updater::updater::{
    Attachment, Attempt, Inspection, PriorAttempt, Readback, ReceiptIdentity,
};
use std::{borrow::Cow, path::PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DetectedController {
    pub component: Component,
    pub attachment: Attachment,
}

#[derive(Debug)]
pub enum Work {
    Inspect {
        product: Product,
        component: Component,
        confirmed: bool,
    },
    ChoosePackage {
        product: Product,
        component: Component,
    },
    Update {
        product: Product,
        expected_package: PackageInfo,
        policy: VersionPolicy,
        path: PathBuf,
        component: Component,
        attachment: Attachment,
        confirmed: bool,
    },
    Verify {
        attempt: PathBuf,
        confirmed: bool,
        same_controller: bool,
        expected_receipt: ReceiptIdentity,
    },
    OpenAttempt,
    ConfigureDemo {
        product: Product,
        component: Component,
        profile: crate::demo::Profile,
    },
    ChooseSample {
        product: Product,
        component: Component,
        sample: crate::demo::SamplePackage,
    },
    Shutdown,
}

#[derive(Debug)]
pub enum Event {
    Inspected(Inspection),
    Package { path: PathBuf, info: PackageInfo },
    Transferred { record: PathBuf, result: Attempt },
    Verified(Readback),
    Prior { path: PathBuf, prior: PriorAttempt },
    Progress(Progress),
    Cancelled,
    Error(String),
    WorkerFailed(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Job {
    Inspect,
    Package,
    Transfer,
    Verify,
    Receipt,
}

#[derive(Clone)]
struct Selected {
    path: PathBuf,
    info: PackageInfo,
    payload_label: String,
}

struct ConnectedDevice {
    attachment: Attachment,
    inspection: Inspection,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetryBlock {
    UncertainOutcome,
    MainDestinationCreated,
    RecordNotFinalized,
}

impl RetryBlock {
    const fn message(self) -> &'static str {
        match self {
            Self::UncertainOutcome => {
                "Transfer outcome unknown. No retry or resume. Keep USB connected and inspect the operation record before taking any action."
            }
            Self::MainDestinationCreated => {
                "No firmware payload bytes were submitted, but a destination file was created on the controller. No retry; inspect the drive before another attempt."
            }
            Self::RecordNotFinalized => {
                "The host record could not be finalized. Keep USB connected and unchanged; inspect the host record before continuing."
            }
        }
    }
}

struct Receipt {
    path: PathBuf,
    identity: ReceiptIdentity,
}

enum Phase {
    /// No controller currently inspected for the active component.
    Disconnected {
        package: Option<Selected>,
        notice: String,
        warning: bool,
    },
    /// Verified update-mode controller inspected and ready for firmware selection or transfer.
    Connected {
        device: ConnectedDevice,
        package: Option<Selected>,
        policy: VersionPolicy,
        notice: String,
        warning: bool,
    },
    /// Firmware transfer in progress on the verified controller.
    Writing {
        device: ConnectedDevice,
        package: Selected,
        progress: Progress,
        invalid_progress: bool,
    },
    /// Transfer completed and finalized; waiting for restart and post-restart readback.
    AwaitingRestart {
        receipt: Receipt,
        package: Option<Selected>,
        previous_version: Option<String>,
        notice: String,
        warning: bool,
    },
    /// Fresh post-restart readback confirmed the installed firmware version.
    Verified { version: String },
    /// Hard safety hold for uncertain transfer outcomes or unfinalized records.
    RecoveryHold {
        block: RetryBlock,
        last_version: Option<String>,
        last_progress: Progress,
    },
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "Borrowed Slint projection exposes independent UI control states; Phase enforces all lifecycle invariants."
)]
pub struct View<'a> {
    pub page: Page,
    pub product: Product,
    pub component: Component,
    pub confirmed: bool,
    pub allow_downgrade: bool,
    pub is_downgrade: bool,
    pub can_allow_downgrade: bool,
    pub is_reinstall: bool,
    pub can_reinstall: bool,
    pub busy: bool,
    pub connected: bool,
    pub main_version: &'a str,
    pub bt_version: &'a str,
    pub installed: &'a str,
    pub has_installed: bool,
    pub has_target: bool,
    pub target: &'a str,
    pub filename: Cow<'a, str>,
    pub payload: &'a str,
    pub digest: &'a str,
    pub progress: Progress,
    pub can_update: bool,
    pub can_choose_package: bool,
    pub can_open_attempt: bool,
    pub can_switch_component: bool,
    pub can_troubleshoot: bool,
    pub can_dismiss_verification: bool,
    pub can_primary: bool,
    pub primary_label: Cow<'a, str>,
    pub notice: &'a str,
    pub warning: bool,
    pub log: &'a [String],
}

pub struct LiveApp {
    product: Product,
    component: Component,
    phase: Phase,
    pending: Option<Job>,
    last_auto_detected: Option<DetectedController>,
    known_main_version: Option<String>,
    prerequisite_notice: Option<String>,
    log: Vec<String>,
}

impl Default for LiveApp {
    fn default() -> Self {
        Self::for_product(products::kk3_max())
    }
}

impl LiveApp {
    /// Start disconnected on the product's first firmware component.
    #[must_use]
    pub fn for_product(product: Product) -> Self {
        Self {
            product,
            component: products::first_component(product),
            phase: Phase::Disconnected {
                package: None,
                notice: String::new(),
                warning: false,
            },
            pending: None,
            last_auto_detected: None,
            known_main_version: None,
            prerequisite_notice: None,
            log: vec![],
        }
    }

    fn sync_prerequisite_notice(&mut self) {
        self.prerequisite_notice =
            products::component_spec(self.product, self.component).and_then(|spec| {
                spec.check_prerequisite_main_version(self.known_main_version.as_deref())
                    .err()
            });
    }

    #[must_use]
    pub const fn product(&self) -> Product {
        self.product
    }

    /// Switch products, dropping the previous product's connection and package.
    /// Refused while work is pending, a restart is unverified or a recovery hold is active.
    pub fn select_product(&mut self, product: Product) -> bool {
        if !self.can_switch_component() || product == self.product {
            return false;
        }
        let log = std::mem::take(&mut self.log);
        *self = Self {
            log,
            ..Self::for_product(product)
        };
        true
    }

    #[must_use]
    pub fn is_busy(&self) -> bool {
        self.pending.is_some()
    }

    #[must_use]
    pub fn has_selected_package(&self) -> bool {
        matches!(
            &self.phase,
            Phase::Disconnected {
                package: Some(_),
                ..
            } | Phase::Connected {
                package: Some(_),
                ..
            } | Phase::Writing { .. }
                | Phase::AwaitingRestart {
                    package: Some(_),
                    ..
                }
        )
    }

    /// Passive USB detection runs only when idle and never during active transfers,
    /// completed verification, or recovery holds. It is limited to the verified
    /// product: other models share its update-mode USB IDs and must be inspected on request.
    #[must_use]
    pub fn can_auto_detect(&self) -> bool {
        products::is_hardware_verified(self.product)
            && self.pending.is_none()
            && matches!(
                self.phase,
                Phase::Disconnected { .. }
                    | Phase::Connected { .. }
                    | Phase::AwaitingRestart { .. }
            )
    }

    /// React to a passive USB observation. Emits `Work::Inspect` or `Work::Verify`
    /// at most once per observed attachment.
    pub fn detect_controller(&mut self, detected: Option<DetectedController>) -> Option<Work> {
        if !self.can_auto_detect() {
            return None;
        }
        match &self.phase {
            Phase::AwaitingRestart { receipt, .. } => {
                let Some(detected) = detected else {
                    self.last_auto_detected = None;
                    return None;
                };
                if detected.component != receipt.identity.component
                    || detected.attachment.generation == receipt.identity.generation
                    || self.last_auto_detected == Some(detected)
                {
                    return None;
                }
                self.last_auto_detected = Some(detected);
                self.start_verify("Controller reconnected. Checking installed version…")
            }
            Phase::Connected { device, .. } => {
                let Some(detected) = detected else {
                    self.last_auto_detected = None;
                    let package = self.take_package();
                    self.phase = Phase::Disconnected {
                        package,
                        notice: String::new(),
                        warning: false,
                    };
                    return None;
                };
                if detected.component != self.component {
                    return None;
                }
                if detected.attachment == device.attachment {
                    self.last_auto_detected = Some(detected);
                    return None;
                }
                if self.last_auto_detected == Some(detected) {
                    return None;
                }
                self.last_auto_detected = Some(detected);
                self.connect()
            }
            Phase::Disconnected { package, .. } => {
                let Some(detected) = detected else {
                    self.last_auto_detected = None;
                    return None;
                };
                if self.last_auto_detected == Some(detected) {
                    return None;
                }
                if detected.component != self.component {
                    if package.is_some() {
                        return None;
                    }
                    self.component = detected.component;
                }
                self.last_auto_detected = Some(detected);
                self.connect()
            }
            Phase::Writing { .. } | Phase::Verified { .. } | Phase::RecoveryHold { .. } => None,
        }
    }

    /// Revoking device confirmation drops back to disconnected unless a recovery
    /// hold or pending verification protects the current state.
    pub fn confirm_model(&mut self, confirmed: bool) {
        if self.pending.is_some() || confirmed {
            return;
        }
        match &self.phase {
            Phase::Connected { .. } | Phase::Verified { .. } => {
                let package = self.take_package();
                self.phase = Phase::Disconnected {
                    package,
                    notice: String::new(),
                    warning: false,
                };
            }
            Phase::Disconnected { .. }
            | Phase::Writing { .. }
            | Phase::AwaitingRestart { .. }
            | Phase::RecoveryHold { .. } => {}
        }
    }

    /// Leave pending restart verification or verified summary cleanly and allow
    /// live USB detection to re-inspect whatever controller is attached.
    /// Never clears a recovery hold.
    pub fn dismiss_verification(&mut self) {
        if self.pending.is_some() {
            return;
        }
        if matches!(
            self.phase,
            Phase::AwaitingRestart { .. } | Phase::Verified { .. }
        ) {
            self.last_auto_detected = None;
            self.phase = Phase::Disconnected {
                package: None,
                notice: String::new(),
                warning: false,
            };
        }
    }

    pub fn connect(&mut self) -> Option<Work> {
        if self.pending.is_some()
            || !matches!(
                self.phase,
                Phase::Disconnected { .. } | Phase::Connected { .. } | Phase::Verified { .. }
            )
        {
            return None;
        }
        if let Phase::Connected { policy, notice, .. } = &mut self.phase {
            *policy = VersionPolicy::UpgradeOnly;
            *notice = "Reading installed version…".into();
        } else if let Phase::Disconnected {
            notice, warning, ..
        } = &mut self.phase
        {
            *notice = "Reading installed version…".into();
            *warning = false;
        }
        self.pending = Some(Job::Inspect);
        Some(Work::Inspect {
            product: self.product,
            component: self.component,
            confirmed: false,
        })
    }

    pub fn select_component(&mut self, component: Component) -> Option<Work> {
        if !self.can_switch_component()
            || component == self.component
            || products::component_spec(self.product, component).is_none()
        {
            return None;
        }
        self.component = component;
        self.phase = Phase::Disconnected {
            package: None,
            notice: String::new(),
            warning: false,
        };
        self.sync_prerequisite_notice();
        None
    }

    pub fn choose_package(&mut self) -> Option<Work> {
        if !self.can_choose_package() {
            return None;
        }
        self.pending = Some(Job::Package);
        Some(Work::ChoosePackage {
            product: self.product,
            component: self.component,
        })
    }

    /// Select an inspected archive download without opening a file picker.
    pub fn use_downloaded_package(&mut self, path: PathBuf, info: PackageInfo) -> bool {
        if !self.can_choose_package()
            || info.model != Model::Kk3Max
            || info.component != self.component
        {
            return false;
        }
        self.selected(path, info);
        true
    }

    /// Toggle one-attempt permission for an inspected downgrade.
    pub fn set_allow_downgrade(&mut self, allow: bool) {
        if self.pending.is_some() {
            return;
        }
        let allowed = self.can_allow_downgrade();
        if let Phase::Connected { policy, .. } = &mut self.phase {
            if !allow {
                if *policy == VersionPolicy::AllowDowngrade {
                    *policy = VersionPolicy::UpgradeOnly;
                }
            } else if allowed {
                *policy = VersionPolicy::AllowDowngrade;
            }
        }
    }

    /// Start a one-attempt same-version repair reinstall when installed and
    /// selected versions match.
    pub fn start_reinstall(&mut self) -> Option<Work> {
        if !self.can_reinstall() {
            return None;
        }
        if let Phase::Connected { policy, .. } = &mut self.phase {
            *policy = VersionPolicy::AllowReinstall;
        }
        self.start()
    }

    /// Clear the selected package while preserving any active device connection.
    pub fn clear_selected_package(&mut self) -> bool {
        if !self.can_choose_package() {
            return false;
        }
        match &mut self.phase {
            Phase::Disconnected { package, .. } => {
                *package = None;
                true
            }
            Phase::Connected {
                package, policy, ..
            } => {
                *package = None;
                *policy = VersionPolicy::UpgradeOnly;
                true
            }
            _ => false,
        }
    }

    /// Surface an archive download or compatibility notice on the current selection screen.
    pub fn set_selection_notice(&mut self, message: impl Into<String>, is_warning: bool) {
        match &mut self.phase {
            Phase::Connected {
                notice, warning, ..
            }
            | Phase::Disconnected {
                notice, warning, ..
            } => {
                *notice = message.into();
                *warning = is_warning;
            }
            _ => {}
        }
    }

    fn can_choose_package(&self) -> bool {
        self.pending.is_none()
            && matches!(
                self.phase,
                Phase::Disconnected { .. } | Phase::Connected { .. }
            )
    }

    pub fn configure_demo(&mut self, profile: crate::demo::Profile) -> Option<Work> {
        if self.pending.is_some() {
            return None;
        }
        *self = Self::for_product(self.product);
        self.pending = Some(Job::Inspect);
        Some(Work::ConfigureDemo {
            product: self.product,
            component: self.component,
            profile,
        })
    }

    pub fn choose_sample(&mut self, sample: crate::demo::SamplePackage) -> Option<Work> {
        self.choose_package()?;
        Some(Work::ChooseSample {
            product: self.product,
            component: self.component,
            sample,
        })
    }

    pub fn open_attempt(&mut self) -> Option<Work> {
        if !self.can_open_attempt() {
            return None;
        }
        self.pending = Some(Job::Receipt);
        Some(Work::OpenAttempt)
    }

    fn can_open_attempt(&self) -> bool {
        self.pending.is_none()
            && matches!(
                self.phase,
                Phase::Disconnected { .. } | Phase::Connected { .. } | Phase::Verified { .. }
            )
    }

    fn can_switch_component(&self) -> bool {
        self.pending.is_none()
            && matches!(
                self.phase,
                Phase::Disconnected { .. } | Phase::Connected { .. } | Phase::Verified { .. }
            )
    }

    fn selected_decision(&self, policy: VersionPolicy) -> Option<VersionDecision> {
        let Phase::Connected {
            device,
            package: Some(package),
            ..
        } = &self.phase
        else {
            return None;
        };
        package
            .info
            .decision_for_installed(&device.inspection.installed_version, policy)
            .ok()
    }

    fn is_downgrade(&self) -> bool {
        self.selected_decision(VersionPolicy::UpgradeOnly)
            == Some(VersionDecision::NewerThanSupported)
    }

    fn is_reinstall(&self) -> bool {
        self.selected_decision(VersionPolicy::UpgradeOnly) == Some(VersionDecision::AlreadyCurrent)
    }

    fn can_override_policy(&self) -> bool {
        self.pending.is_none()
            && self.prerequisite_notice.is_none()
            && matches!(
                &self.phase,
                Phase::Connected {
                    device,
                    package: Some(package),
                    ..
                } if device.inspection.cleanup_errors.is_empty()
                    && package.info.model == Model::Kk3Max
                    && package.info.component == self.component
            )
    }

    fn can_allow_downgrade(&self) -> bool {
        self.can_override_policy() && self.is_downgrade()
    }

    fn can_reinstall(&self) -> bool {
        self.can_override_policy() && self.is_reinstall()
    }

    fn transport_component(&self) -> Component {
        if products::component_spec(self.product, self.component)
            .is_some_and(|spec| spec.transport == UpdateTransport::MassStorageVolume)
        {
            Component::Main
        } else {
            self.component
        }
    }

    fn is_target_recognized(&self, target: &gulikit_platform::discovery::NativeCandidate) -> bool {
        let transport = self.transport_component();
        if products::is_hardware_verified(self.product) {
            target.has_known_usb_ids(transport)
        } else {
            target.has_known_usb_ids(transport)
                || (transport == Component::Main
                    && target.main_volume_candidate
                    && !target.conflicting_model)
        }
    }

    fn is_untested_uncomparable(&self) -> bool {
        if products::is_hardware_verified(self.product) {
            return false;
        }
        let Phase::Connected {
            device,
            package: Some(_),
            policy,
            ..
        } = &self.phase
        else {
            return false;
        };
        device.inspection.decision == VersionDecision::Unknown
            || device.inspection.installed_version == "unknown"
            || self.selected_decision(*policy).is_none()
    }

    #[must_use]
    pub fn can_update(&self) -> bool {
        let Phase::Connected {
            device,
            package: Some(package),
            policy,
            ..
        } = &self.phase
        else {
            return false;
        };
        let decision_ok = self.selected_decision(*policy) == Some(VersionDecision::Eligible)
            || self.is_untested_uncomparable();
        self.pending.is_none()
            && self.prerequisite_notice.is_none()
            && device.inspection.cleanup_errors.is_empty()
            && package.info.model == Model::Kk3Max
            && package.info.component == self.component
            && decision_ok
    }

    pub fn start(&mut self) -> Option<Work> {
        if !self.can_update() {
            return None;
        }
        let Phase::Connected {
            device,
            package: Some(package),
            policy,
            ..
        } = std::mem::replace(
            &mut self.phase,
            Phase::Disconnected {
                package: None,
                notice: String::new(),
                warning: false,
            },
        )
        else {
            return None;
        };
        let work = Work::Update {
            product: self.product,
            expected_package: package.info.clone(),
            policy,
            path: package.path.clone(),
            component: self.component,
            attachment: device.attachment,
            confirmed: true,
        };
        let total = package.info.payload_size;
        self.pending = Some(Job::Transfer);
        self.phase = Phase::Writing {
            device,
            package,
            progress: Progress {
                submitted: 0,
                confirmed: 0,
                total,
            },
            invalid_progress: false,
        };
        Some(work)
    }

    fn start_verify(&mut self, message: &str) -> Option<Work> {
        let Phase::AwaitingRestart {
            receipt,
            notice,
            warning,
            ..
        } = &mut self.phase
        else {
            return None;
        };
        self.pending = Some(Job::Verify);
        *notice = message.into();
        *warning = false;
        Some(Work::Verify {
            attempt: receipt.path.clone(),
            confirmed: true,
            same_controller: true,
            expected_receipt: receipt.identity.clone(),
        })
    }

    pub fn primary(&mut self) -> Option<Work> {
        if self.pending.is_some() {
            return None;
        }
        match self.phase {
            Phase::Disconnected { .. } => self.connect(),
            Phase::Connected { .. } => self.start(),
            Phase::Writing { .. } | Phase::RecoveryHold { .. } => None,
            Phase::AwaitingRestart { .. } => self.start_verify("Reading the restarted controller…"),
            Phase::Verified { .. } => {
                if let Some(component) = self.other_component() {
                    self.select_component(component)
                } else {
                    self.dismiss_verification();
                    None
                }
            }
        }
    }

    /// The product's other firmware component, when it has two.
    fn other_component(&self) -> Option<Component> {
        let other = match self.component {
            Component::Main => Component::Bluetooth,
            Component::Bluetooth => Component::Main,
        };
        products::component_spec(self.product, other).map(|_| other)
    }

    fn take_package(&mut self) -> Option<Selected> {
        match &mut self.phase {
            Phase::Disconnected { package, .. }
            | Phase::Connected { package, .. }
            | Phase::AwaitingRestart { package, .. } => package.take(),
            Phase::Writing { package, .. } => Some(package.clone()),
            Phase::Verified { .. } | Phase::RecoveryHold { .. } => None,
        }
    }

    fn enter_recovery_hold(&mut self, block: RetryBlock, detail: String) {
        let last_version = self.current_installed_version().map(str::to_owned);
        let last_progress = self.current_progress();
        self.pending = None;
        self.log.push(detail);
        self.phase = Phase::RecoveryHold {
            block,
            last_version,
            last_progress,
        };
    }

    fn current_progress(&self) -> Progress {
        match &self.phase {
            Phase::Writing { progress, .. } => *progress,
            Phase::RecoveryHold { last_progress, .. } => *last_progress,
            _ => Progress {
                submitted: 0,
                confirmed: 0,
                total: 0,
            },
        }
    }

    fn enrich_error(&self, error: String) -> String {
        if products::is_hardware_verified(self.product) {
            enrich_error_for_host(
                error,
                self.component,
                gulikit_platform::host::Host::current(),
            )
        } else {
            error
        }
    }

    fn handle_error(&mut self, error: String, worker_failed: bool) {
        let job = self.pending.take();
        let message = self.enrich_error(error);
        self.log.push(message.clone());
        match job {
            Some(Job::Transfer) => {
                let hold = matches!(
                    &self.phase,
                    Phase::Writing {
                        progress,
                        invalid_progress,
                        ..
                    } if progress.submitted > 0 || *invalid_progress
                );
                if worker_failed || hold {
                    self.enter_recovery_hold(RetryBlock::UncertainOutcome, message);
                } else {
                    let package = self.take_package();
                    self.phase = Phase::Disconnected {
                        package,
                        notice: message,
                        warning: true,
                    };
                }
            }
            Some(Job::Verify) => {
                if let Phase::AwaitingRestart {
                    notice, warning, ..
                } = &mut self.phase
                {
                    *notice = message;
                    *warning = true;
                }
            }
            Some(Job::Package) => match &mut self.phase {
                Phase::Connected {
                    package,
                    policy,
                    notice,
                    warning,
                    ..
                } => {
                    *package = None;
                    *policy = VersionPolicy::UpgradeOnly;
                    *notice = message;
                    *warning = true;
                }
                Phase::Disconnected {
                    package,
                    notice,
                    warning,
                } => {
                    *package = None;
                    *notice = message;
                    *warning = true;
                }
                _ => {}
            },
            Some(Job::Inspect) => {
                let package = self.take_package();
                self.phase = Phase::Disconnected {
                    package,
                    notice: message,
                    warning: true,
                };
            }
            Some(Job::Receipt) => match &mut self.phase {
                Phase::Connected {
                    notice, warning, ..
                }
                | Phase::Disconnected {
                    notice, warning, ..
                } => {
                    *notice = message;
                    *warning = true;
                }
                Phase::Verified { .. } => {
                    self.phase = Phase::Disconnected {
                        package: None,
                        notice: message,
                        warning: true,
                    };
                }
                _ => {}
            },
            None => {}
        }
    }

    pub fn accept(&mut self, event: Event) {
        match event {
            Event::Progress(next) if self.pending == Some(Job::Transfer) => {
                if let Phase::Writing {
                    progress,
                    invalid_progress,
                    ..
                } = &mut self.phase
                {
                    if next.total != progress.total
                        || next.submitted > next.total
                        || next.submitted < progress.submitted
                        || next.confirmed > next.total
                        || next.confirmed > next.submitted
                        || next.confirmed < progress.confirmed
                    {
                        *invalid_progress = true;
                    } else if !*invalid_progress {
                        *progress = next;
                    }
                }
                return;
            }
            Event::Progress(_) => return,
            Event::WorkerFailed(error) if self.pending.is_some() => {
                self.handle_error(error, true);
            }
            Event::Error(error) if self.pending.is_some() => {
                self.handle_error(error, false);
            }
            Event::Cancelled => self.handle_cancelled(),
            Event::Inspected(inspection)
                if self.pending == Some(Job::Inspect) && inspection.component == self.component =>
            {
                self.inspected(inspection);
            }
            Event::Package { path, info } if self.pending == Some(Job::Package) => {
                self.selected(path, info);
            }
            Event::Transferred { record, result } if self.pending == Some(Job::Transfer) => {
                self.transferred(record, result);
            }
            Event::Verified(result) if self.pending == Some(Job::Verify) => self.verified(result),
            Event::Prior { path, prior } if self.pending == Some(Job::Receipt) => {
                self.loaded(path, prior);
            }
            _ => {
                if self.pending.is_some() {
                    self.handle_error(
                        "Unexpected updater response. Inspect the operation record.".into(),
                        true,
                    );
                }
            }
        }
        if self.log.len() > 200 {
            self.log.drain(..self.log.len() - 200);
        }
    }

    fn handle_cancelled(&mut self) {
        let job = self.pending.take();
        match job {
            Some(Job::Transfer) => {
                let hold = matches!(
                    &self.phase,
                    Phase::Writing {
                        progress,
                        invalid_progress,
                        ..
                    } if progress.submitted > 0 || *invalid_progress
                );
                if hold {
                    self.enter_recovery_hold(
                        RetryBlock::UncertainOutcome,
                        "Cancelled after possible submission. Inspect the operation record.".into(),
                    );
                } else if matches!(self.phase, Phase::Writing { .. }) {
                    let Phase::Writing {
                        device, package, ..
                    } = std::mem::replace(
                        &mut self.phase,
                        Phase::Disconnected {
                            package: None,
                            notice: String::new(),
                            warning: false,
                        },
                    )
                    else {
                        return;
                    };
                    self.phase = Phase::Connected {
                        device,
                        package: Some(package),
                        policy: VersionPolicy::UpgradeOnly,
                        notice: "Update cancelled before writing.".into(),
                        warning: false,
                    };
                }
            }
            Some(Job::Verify) => {
                if let Phase::AwaitingRestart {
                    notice, warning, ..
                } = &mut self.phase
                {
                    *notice = "Version check cancelled.".into();
                    *warning = false;
                }
            }
            Some(Job::Package | Job::Inspect | Job::Receipt) | None => {
                if let Phase::Connected {
                    notice, warning, ..
                }
                | Phase::Disconnected {
                    notice, warning, ..
                } = &mut self.phase
                {
                    *notice = "Selection cancelled. No new operation started.".into();
                    *warning = false;
                }
            }
        }
    }

    fn inspected(&mut self, inspection: Inspection) {
        self.pending = None;
        if !self.is_target_recognized(&inspection.target) {
            let package = self.take_package();
            let message = "Unrecognized controller USB IDs.".to_owned();
            self.log.push(message.clone());
            self.phase = Phase::Disconnected {
                package,
                notice: message,
                warning: true,
            };
            return;
        }
        let attachment = Attachment::from(&inspection.target);
        let mut entry = format!(
            "{} {}: {}",
            products::short_name(self.product),
            inspection.component,
            inspection.installed_version
        );
        let cleanup = inspection.cleanup_errors.join("\n");
        if !cleanup.is_empty() {
            entry.push('\n');
            entry.push_str(&cleanup);
        }
        self.log.push(entry);
        self.last_auto_detected = Some(DetectedController {
            component: inspection.component,
            attachment,
        });
        let package = self
            .take_package()
            .filter(|selected| selected.info.component == inspection.component);
        if !inspection.cleanup_errors.is_empty() {
            self.phase = Phase::Disconnected {
                package,
                notice: cleanup,
                warning: true,
            };
            return;
        }
        if inspection.component == Component::Main {
            self.known_main_version = Some(inspection.installed_version.clone());
        }
        self.sync_prerequisite_notice();
        self.phase = Phase::Connected {
            device: ConnectedDevice {
                attachment,
                inspection,
            },
            package,
            policy: VersionPolicy::UpgradeOnly,
            notice: String::new(),
            warning: false,
        };
    }

    fn selected(&mut self, path: PathBuf, info: PackageInfo) {
        self.pending = None;
        if info.model != Model::Kk3Max || info.component != self.component {
            let message = "This package is for a different model or component.".to_owned();
            match &mut self.phase {
                Phase::Connected {
                    package,
                    policy,
                    notice,
                    warning,
                    ..
                } => {
                    *package = None;
                    *policy = VersionPolicy::UpgradeOnly;
                    *notice = message;
                    *warning = true;
                }
                Phase::Disconnected {
                    package,
                    notice,
                    warning,
                } => {
                    *package = None;
                    *notice = message;
                    *warning = true;
                }
                _ => {}
            }
            return;
        }
        let selected = Selected {
            path,
            payload_label: format!("{} bytes", info.payload_size),
            info,
        };
        match &mut self.phase {
            Phase::Connected {
                package,
                policy,
                notice,
                warning,
                ..
            } => {
                *package = Some(selected);
                *policy = VersionPolicy::UpgradeOnly;
                notice.clear();
                *warning = false;
            }
            Phase::Disconnected {
                package,
                notice,
                warning,
            } => {
                *package = Some(selected);
                if !*warning {
                    notice.clear();
                }
            }
            _ => return,
        }
        self.log.push("Reviewed firmware package selected.".into());
    }

    fn transfer_matches_request(&self, result: &Attempt) -> bool {
        let Phase::Writing {
            device,
            package,
            progress,
            invalid_progress,
        } = &self.phase
        else {
            return false;
        };
        if *invalid_progress {
            return false;
        }
        result.package.component == self.component
            && device.attachment == Attachment::from(&result.target)
            && package.info == result.package
            && result.transfer.bytes_confirmed <= progress.total
            && result.transfer.bytes_submitted <= progress.total
            && result.transfer.bytes_submitted >= progress.submitted
            && result.transfer.bytes_confirmed <= result.transfer.bytes_submitted
            && result.transfer.bytes_confirmed >= progress.confirmed
            && match result.transfer.outcome {
                Outcome::TransferCompletedAwaitingVerification => {
                    result.transfer.bytes_submitted == progress.total
                        && result.transfer.bytes_confirmed == progress.total
                }
                Outcome::TransferSubmittedPendingCompletion => {
                    result.transfer.bytes_submitted == progress.total
                }
                Outcome::Refused
                | Outcome::AlreadyCurrent
                | Outcome::NewerThanSupported
                | Outcome::CancelledBeforeWrite => {
                    result.transfer.bytes_submitted == 0
                        && result.transfer.bytes_confirmed == 0
                        && !result.transfer.main_destination_created
                }
                Outcome::DestinationCreatedWithoutPayload => {
                    result.transfer.bytes_submitted == 0
                        && result.transfer.bytes_confirmed == 0
                        && result.transfer.main_destination_created
                }
                Outcome::OutcomeUnknown => true,
                Outcome::InstalledVerified => false,
            }
    }

    fn transferred(&mut self, record: PathBuf, mut result: Attempt) {
        if !self.transfer_matches_request(&result) {
            self.enter_recovery_hold(
                RetryBlock::UncertainOutcome,
                "Inconsistent transfer result. Inspect the operation record before continuing."
                    .into(),
            );
            return;
        }
        self.pending = None;
        let notice = operation_notice(
            result.transfer.error.take(),
            &result.transfer.cleanup_errors,
        );
        self.log.push(format!(
            "{:?}: {} confirmed bytes\nRecord: {}\n{}",
            result.transfer.outcome,
            result.transfer.bytes_confirmed,
            record.display(),
            notice
        ));
        if !result.record_finalized {
            self.enter_recovery_hold(
                RetryBlock::RecordNotFinalized,
                if notice.is_empty() {
                    RetryBlock::RecordNotFinalized.message().into()
                } else {
                    notice
                },
            );
            return;
        }
        let Phase::Writing {
            device,
            package,
            progress,
            ..
        } = std::mem::replace(
            &mut self.phase,
            Phase::Disconnected {
                package: None,
                notice: String::new(),
                warning: false,
            },
        )
        else {
            return;
        };
        let final_progress = Progress {
            submitted: result.transfer.bytes_submitted,
            confirmed: result.transfer.bytes_confirmed,
            total: progress.total,
        };
        self.phase =
            next_phase_after_transfer(record, result, device, package, final_progress, notice);
    }

    fn readback_verifies_receipt(&self, result: &Readback) -> bool {
        let Phase::AwaitingRestart { receipt, .. } = &self.phase else {
            return false;
        };
        let transport = if products::component_spec(self.product, receipt.identity.component)
            .is_some_and(|spec| spec.transport == UpdateTransport::MassStorageVolume)
        {
            Component::Main
        } else {
            receipt.identity.component
        };
        let target_ok = if products::is_hardware_verified(self.product) {
            result.target.has_known_usb_ids(receipt.identity.component)
        } else {
            result.target.has_known_usb_ids(transport)
                || (transport == Component::Main
                    && result.target.main_volume_candidate
                    && !result.target.conflicting_model)
        };
        target_ok
            && result.source_attempt == receipt.path
            && result.transfer.outcome == Outcome::InstalledVerified
            && result.transfer.error.is_none()
            && result.transfer.cleanup_errors.is_empty()
            && result.verification.as_ref().is_some_and(|v| {
                v.generation == result.target.generation
                    && v.component == receipt.identity.component
                    && v.previous_generation == receipt.identity.generation
                    && v.expected_version == receipt.identity.expected_version
                    && verify_restart(receipt.identity.outcome, v) == Outcome::InstalledVerified
            })
    }

    fn verified(&mut self, result: Readback) {
        self.pending = None;
        let verified = self.readback_verifies_receipt(&result);
        let raw_notice = operation_notice(result.transfer.error, &result.transfer.cleanup_errors);
        if verified {
            if let Some(observation) = result.verification {
                if observation.component == Component::Main {
                    self.known_main_version = Some(observation.version.clone());
                    self.sync_prerequisite_notice();
                }
                self.phase = Phase::Verified {
                    version: observation.version,
                };
                self.log
                    .push("Confirmed by a fresh version read after restart.".into());
            }
            return;
        }
        let message = if !raw_notice.is_empty() {
            self.enrich_error(raw_notice)
        } else if let Some(observation) = &result.verification {
            if observation.generation == observation.previous_generation {
                "Controller has not restarted yet. Power it on normally once, then re-enter update mode."
                    .into()
            } else if observation.version != observation.expected_version {
                if !products::is_hardware_verified(self.product) {
                    format!(
                        "The device still reports {} instead of {}. Start it normally once, then enter update mode again, or choose Done.",
                        observation.version, observation.expected_version
                    )
                } else if observation.component == Component::Main {
                    format!(
                        "Controller still reports {} instead of {}. Turn it on normally once (with USB-C power if battery is low), then re-enter APG + A, or choose Done.",
                        observation.version, observation.expected_version
                    )
                } else {
                    format!(
                        "Controller still reports {} instead of {}. Power off and on normally, then re-enter update mode, or choose Done.",
                        observation.version, observation.expected_version
                    )
                }
            } else {
                "Version not verified. Check the restart and inspect the operation record.".into()
            }
        } else {
            "Version not verified. Check the restart and inspect the operation record.".into()
        };
        if let Phase::AwaitingRestart {
            notice,
            warning,
            previous_version,
            ..
        } = &mut self.phase
        {
            if let Some(observation) = &result.verification {
                *previous_version = Some(observation.version.clone());
            }
            notice.clone_from(&message);
            *warning = true;
        }
        self.log.push(message);
    }

    fn loaded(&mut self, path: PathBuf, prior: PriorAttempt) {
        self.pending = None;
        if !matches!(
            self.phase,
            Phase::Disconnected { .. } | Phase::Connected { .. } | Phase::Verified { .. }
        ) {
            return;
        }
        self.product = prior.record["package"]["product_id"]
            .as_str()
            .and_then(|id| {
                gulikit_core::identity::DeviceCatalog::shared()
                    .get(id)
                    .or_else(|| crate::archive::product_by_archive_slug(id))
            })
            .unwrap_or_else(products::kk3_max);
        self.component = prior.component;
        let unfinalized = prior
            .record
            .get("record_finalized")
            .is_some_and(|value| value.as_bool() != Some(true));
        if unfinalized {
            self.enter_recovery_hold(
                RetryBlock::RecordNotFinalized,
                RetryBlock::RecordNotFinalized.message().into(),
            );
            return;
        }
        match prior.outcome {
            Outcome::OutcomeUnknown => {
                self.enter_recovery_hold(
                    RetryBlock::UncertainOutcome,
                    RetryBlock::UncertainOutcome.message().into(),
                );
                return;
            }
            Outcome::DestinationCreatedWithoutPayload => {
                self.enter_recovery_hold(
                    RetryBlock::MainDestinationCreated,
                    RetryBlock::MainDestinationCreated.message().into(),
                );
                return;
            }
            _ => {}
        }
        if prior.require_verifiable().is_ok() {
            self.phase = Phase::AwaitingRestart {
                receipt: Receipt {
                    path,
                    identity: ReceiptIdentity {
                        component: prior.component,
                        outcome: prior.outcome,
                        generation: prior.generation,
                        expected_version: prior.expected_version,
                        package: prior.record["package"].clone(),
                    },
                },
                package: None,
                previous_version: None,
                notice: "Reconnect the controller in update mode to verify automatically, or choose Check version. This record cannot resume a transfer.".into(),
                warning: false,
            };
        } else {
            self.phase = Phase::Disconnected {
                package: None,
                notice: "This record does not establish a transfer that can be verified. Inspect its outcome and recovery guidance.".into(),
                warning: true,
            };
        }
    }

    fn current_installed_version(&self) -> Option<&str> {
        match &self.phase {
            Phase::Connected { device, .. } | Phase::Writing { device, .. } => {
                Some(device.inspection.installed_version.as_str())
            }
            Phase::AwaitingRestart {
                previous_version, ..
            } => previous_version.as_deref(),
            Phase::Verified { version, .. } => Some(version.as_str()),
            Phase::RecoveryHold { last_version, .. } => last_version.as_deref(),
            Phase::Disconnected { .. } => None,
        }
    }

    fn component_version(&self, component: Component) -> &str {
        if component == self.component {
            self.current_installed_version().unwrap_or("Not connected")
        } else {
            "—"
        }
    }

    fn selected_package(&self) -> Option<&Selected> {
        match &self.phase {
            Phase::Disconnected { package, .. }
            | Phase::Connected { package, .. }
            | Phase::AwaitingRestart { package, .. } => package.as_ref(),
            Phase::Writing { package, .. } => Some(package),
            Phase::Verified { .. } | Phase::RecoveryHold { .. } => None,
        }
    }

    fn target_version(&self) -> &str {
        match &self.phase {
            Phase::Verified { version, .. } => version.as_str(),
            Phase::AwaitingRestart { receipt, .. } => receipt.identity.expected_version.as_str(),
            _ => self
                .selected_package()
                .map_or("No firmware selected", |p| p.info.version.as_str()),
        }
    }

    fn page(&self) -> Page {
        match self.phase {
            Phase::Disconnected { .. } => Page::Connect,
            Phase::Connected { .. } => Page::Ready,
            Phase::Writing { .. } => Page::Writing,
            Phase::AwaitingRestart { .. } => Page::Restart,
            Phase::Verified { .. } => Page::Verified,
            Phase::RecoveryHold { .. } => Page::Failed,
        }
    }

    fn display_notice(&self) -> (&str, bool) {
        match &self.phase {
            Phase::RecoveryHold { block, .. } => (block.message(), true),
            Phase::Disconnected {
                notice, warning, ..
            } => {
                if !notice.is_empty() && *warning {
                    (notice.as_str(), true)
                } else if let Some(prereq) = self.prerequisite_notice.as_deref() {
                    (prereq, true)
                } else {
                    (notice.as_str(), *warning)
                }
            }
            Phase::Connected {
                package,
                policy,
                notice,
                warning,
                ..
            } => {
                if !notice.is_empty() && *warning {
                    (notice.as_str(), true)
                } else if let Some(prereq) = self.prerequisite_notice.as_deref() {
                    (prereq, true)
                } else if !notice.is_empty() {
                    (notice.as_str(), *warning)
                } else if package.is_none() {
                    (
                        "Select a firmware version from the list or choose a local ZIP.",
                        false,
                    )
                } else if self.is_downgrade() && *policy == VersionPolicy::UpgradeOnly {
                    (
                        "Selected version is older than installed firmware. Allow the downgrade to continue.",
                        true,
                    )
                } else if self.is_reinstall() {
                    ("This version is already installed.", false)
                } else if !self.is_untested_uncomparable()
                    && self.selected_decision(*policy) != Some(VersionDecision::Eligible)
                {
                    (
                        "Installed version cannot be updated with this package.",
                        true,
                    )
                } else {
                    ("", false)
                }
            }
            Phase::Writing {
                invalid_progress: true,
                ..
            } => (RetryBlock::UncertainOutcome.message(), true),
            Phase::Writing { .. } if self.product.category == ProductCategory::Controller => (
                "Keep USB-C connected until the controller powers off automatically.",
                false,
            ),
            Phase::Writing { .. } => ("Keep the device connected until the transfer ends.", false),
            Phase::AwaitingRestart {
                notice, warning, ..
            } => {
                if notice.is_empty() {
                    (
                        "Verification pending. Restart normally, then enter update mode again so the new version can be read.",
                        false,
                    )
                } else {
                    (notice.as_str(), *warning)
                }
            }
            Phase::Verified { .. } => ("Confirmed by a fresh version read after restart.", false),
        }
    }

    fn can_primary(&self) -> bool {
        if self.pending.is_some() {
            return false;
        }
        match self.phase {
            Phase::Disconnected { .. } | Phase::AwaitingRestart { .. } | Phase::Verified { .. } => {
                true
            }
            Phase::Connected { .. } => self.can_update(),
            Phase::Writing { .. } | Phase::RecoveryHold { .. } => false,
        }
    }

    fn primary_label(&self) -> Cow<'_, str> {
        match &self.phase {
            Phase::Disconnected { .. } => "Inspect device".into(),
            Phase::Connected { package: None, .. } => "Select firmware".into(),
            Phase::Connected { .. } if self.is_reinstall() => "Up to date".into(),
            Phase::Connected { .. } if self.is_downgrade() => {
                format!("Downgrade to {}", self.target_version()).into()
            }
            Phase::Connected { .. } => format!("Update to {}", self.target_version()).into(),
            Phase::Writing { .. } => "Updating…".into(),
            Phase::AwaitingRestart { .. } => "Check version".into(),
            Phase::Verified { .. } => match self.other_component() {
                Some(Component::Bluetooth) => "Continue to Bluetooth".into(),
                Some(Component::Main) => "Continue to Main".into(),
                None => "Done".into(),
            },
            Phase::RecoveryHold { .. } => "Update stopped".into(),
        }
    }

    #[must_use]
    pub fn view(&self) -> View<'_> {
        let (notice, warning) = self.display_notice();
        let connected = matches!(self.phase, Phase::Connected { .. } | Phase::Verified { .. });
        let progress = self.current_progress();
        let allow_downgrade = matches!(
            self.phase,
            Phase::Connected {
                policy: VersionPolicy::AllowDowngrade,
                ..
            }
        );
        View {
            page: self.page(),
            product: self.product,
            has_installed: self.current_installed_version().is_some(),
            has_target: self.has_selected_package()
                || matches!(
                    self.phase,
                    Phase::AwaitingRestart { .. } | Phase::Verified { .. }
                ),
            component: self.component,
            confirmed: connected,
            allow_downgrade,
            is_downgrade: self.is_downgrade(),
            can_allow_downgrade: self.can_allow_downgrade(),
            is_reinstall: self.is_reinstall(),
            can_reinstall: self.can_reinstall(),
            busy: self.is_busy(),
            connected,
            main_version: self.component_version(Component::Main),
            bt_version: self.component_version(Component::Bluetooth),
            installed: self.current_installed_version().unwrap_or("Not connected"),
            target: self.target_version(),
            filename: self.selected_package().map_or_else(
                || "No firmware selected".into(),
                |p| p.path.file_name().unwrap_or_default().to_string_lossy(),
            ),
            payload: self
                .selected_package()
                .map_or("", |p| p.payload_label.as_str()),
            digest: self
                .selected_package()
                .map_or("", |p| p.info.payload_sha256.as_str()),
            progress,
            can_update: self.can_update(),
            can_choose_package: self.can_choose_package(),
            can_open_attempt: self.can_open_attempt(),
            can_switch_component: self.can_switch_component(),
            can_troubleshoot: self.pending.is_none()
                && !matches!(
                    self.phase,
                    Phase::AwaitingRestart { .. } | Phase::RecoveryHold { .. }
                ),
            can_dismiss_verification: self.pending.is_none()
                && matches!(
                    self.phase,
                    Phase::AwaitingRestart { .. } | Phase::Verified { .. }
                ),
            can_primary: self.can_primary(),
            primary_label: self.primary_label(),
            notice,
            warning,
            log: &self.log,
        }
    }
}

fn next_phase_after_transfer(
    record: PathBuf,
    result: Attempt,
    mut device: ConnectedDevice,
    package: Selected,
    final_progress: Progress,
    notice: String,
) -> Phase {
    match result.transfer.outcome {
        Outcome::TransferCompletedAwaitingVerification
        | Outcome::TransferSubmittedPendingCompletion => Phase::AwaitingRestart {
            receipt: Receipt {
                path: record,
                identity: ReceiptIdentity {
                    component: result.package.component,
                    outcome: result.transfer.outcome,
                    generation: result.target.generation,
                    expected_version: result.package.version.clone(),
                    package: serde_json::to_value(&result.package)
                        .expect("package metadata serializes"),
                },
            },
            package: Some(package),
            previous_version: Some(device.inspection.installed_version),
            notice,
            warning: false,
        },
        Outcome::AlreadyCurrent | Outcome::NewerThanSupported => {
            device.inspection.decision = if result.transfer.outcome == Outcome::AlreadyCurrent {
                VersionDecision::AlreadyCurrent
            } else {
                VersionDecision::NewerThanSupported
            };
            if let Some(version) = result.transfer.prewrite_version {
                device.inspection.installed_version = version;
            }
            Phase::Connected {
                device,
                package: Some(package),
                policy: VersionPolicy::UpgradeOnly,
                notice,
                warning: false,
            }
        }
        outcome => {
            if outcome == Outcome::OutcomeUnknown || result.transfer.bytes_submitted > 0 {
                Phase::RecoveryHold {
                    block: RetryBlock::UncertainOutcome,
                    last_version: Some(device.inspection.installed_version),
                    last_progress: final_progress,
                }
            } else if outcome == Outcome::DestinationCreatedWithoutPayload {
                Phase::RecoveryHold {
                    block: RetryBlock::MainDestinationCreated,
                    last_version: Some(device.inspection.installed_version),
                    last_progress: final_progress,
                }
            } else {
                Phase::Disconnected {
                    package: Some(package),
                    notice: if notice.is_empty() {
                        format!("Update stopped: {outcome:?}.")
                    } else {
                        notice
                    },
                    warning: true,
                }
            }
        }
    }
}

fn enrich_error_for_host(
    error: String,
    component: Component,
    host: gulikit_platform::host::Host,
) -> String {
    if component == Component::Main
        && error.contains("Unknown or incompatible installed firmware version")
    {
        return "Controller version is unreadable (common before a normal restart). Turn the controller on normally once with USB-C power, then re-enter APG + A."
            .into();
    }
    if is_permission_error(&error) {
        let guidance = match host {
            gulikit_platform::host::Host::Linux => Some(
                gulikit_platform::linux_sysfs::permission_guidance(component),
            ),
            gulikit_platform::host::Host::Windows => Some(
                gulikit_platform::windows_discovery::permission_guidance(component),
            ),
            _ => None,
        };
        if let Some(guidance) = guidance
            && !error.contains(guidance)
        {
            return format!("{error}\n\n{guidance}");
        }
    }
    error
}

fn is_permission_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("permission denied")
        || lower.contains("access is denied")
        || lower.contains("operation not permitted")
        || lower.contains("eacces")
        || lower.contains("eperm")
}

fn operation_notice(error: Option<String>, cleanup_errors: &[String]) -> String {
    let mut notice = error.unwrap_or_default();
    for error in cleanup_errors {
        if !notice.is_empty() {
            notice.push('\n');
        }
        notice.push_str(error);
    }
    notice
}

#[cfg(test)]
mod host_error_tests {
    use super::*;
    use gulikit_platform::host::Host;

    #[test]
    fn linux_permission_errors_append_least_privilege_udev_guidance() {
        let enriched = enrich_error_for_host(
            "Failed to open USB device: Permission denied (os error 13)".into(),
            Component::Bluetooth,
            Host::Linux,
        );
        assert!(enriched.contains("Permission denied"));
        assert!(enriched.contains("TAG+=\"uaccess\""));
        assert!(enriched.contains("8087"));
    }

    #[test]
    fn windows_permission_errors_append_windows_access_guidance() {
        let enriched = enrich_error_for_host(
            "Opening handle failed: Access is denied".into(),
            Component::Bluetooth,
            Host::Windows,
        );
        assert!(enriched.contains("Access is denied"));
        assert!(enriched.contains("IOCTL_SCSI_PASS_THROUGH_DIRECT"));

        let main = enrich_error_for_host(
            "Write failed: Access is denied".into(),
            Component::Main,
            Host::Windows,
        );
        assert!(main.contains("34d3:1100"));
        assert!(main.contains("FAT"));
    }

    #[test]
    fn non_permission_and_macos_errors_preserve_message() {
        let plain = enrich_error_for_host(
            "Timed out waiting for device".into(),
            Component::Main,
            Host::Linux,
        );
        assert_eq!(plain, "Timed out waiting for device");

        let mac = enrich_error_for_host(
            "Permission denied".into(),
            Component::Bluetooth,
            Host::MacOs,
        );
        assert_eq!(mac, "Permission denied");
    }

    fn fake_inspection(component: Component, version: &str) -> Inspection {
        Inspection {
            component,
            installed_version: version.into(),
            decision: VersionDecision::Unknown,
            raw_version_bytes: vec![],
            qualified_bot_lun: None,
            cleanup_errors: vec![],
            target: gulikit_platform::discovery::NativeCandidate {
                ancestor: 1,
                generation: 1,
                main_volume_candidate: true,
                bluetooth_transport_candidate: true,
                observed_profile: true,
                conflicting_model: false,
                usb: Some(gulikit_platform::discovery::UsbIdentity::for_update_mode(
                    component,
                )),
                storage_identities: vec![],
                disks: vec![],
                mount: None,
            },
            identity_provenance: "test",
        }
    }

    fn inspect_and_select_bt(app: &mut LiveApp, id: &str) {
        app.connect().unwrap();
        app.accept(Event::Inspected(fake_inspection(
            Component::Bluetooth,
            "1.10",
        )));
        app.choose_package().unwrap();
        app.accept(Event::Package {
            path: format!("{id}_BT_V1.19.bin").into(),
            info: PackageInfo {
                model: Model::Kk3Max,
                product_id: Some(id.into()),
                component: Component::Bluetooth,
                version: "1.19".into(),
                payload_size: 1024,
                payload_sha256: "a".repeat(64),
                archive_sha256: "b".repeat(64),
                source_url: "local://untested".into(),
                member: format!("{id}_BT_V1.19.bin"),
                archive_selection: None,
            },
        });
    }

    #[test]
    fn bluetooth_prerequisite_main_version_blocks_update_when_too_old() {
        for id in ["kingkong-2", "kingkong-2-pro", "zen-pro"] {
            let product = gulikit_core::identity::DeviceCatalog::shared()
                .get(id)
                .unwrap();
            let mut app = LiveApp::for_product(product);
            app.connect().unwrap();
            app.accept(Event::Inspected(fake_inspection(Component::Main, "3.5")));
            app.select_component(Component::Bluetooth);
            assert!(app.view().warning, "{id}");
            assert!(
                app.view().notice.contains("V3.6"),
                "{id}: {}",
                app.view().notice
            );

            inspect_and_select_bt(&mut app, id);
            assert!(
                !app.can_update(),
                "{id} must block BT update when Main < 3.6"
            );
            assert!(app.start().is_none(), "{id}");
            assert!(app.view().warning, "{id}");
            assert!(
                app.view().notice.contains("V3.6"),
                "{id}: {}",
                app.view().notice
            );

            // Updating/re-inspecting Main to >= 3.6 clears the prerequisite block.
            app.select_component(Component::Main);
            app.connect().unwrap();
            app.accept(Event::Inspected(fake_inspection(Component::Main, "3.6")));
            app.select_component(Component::Bluetooth);
            assert!(!app.view().warning, "{id}");
            inspect_and_select_bt(&mut app, id);
            assert!(
                app.can_update(),
                "{id} should allow BT update when Main >= 3.6"
            );
        }
    }
}
