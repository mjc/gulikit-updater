//! An in-memory device. The shared UI controller owns selection, transfer and verification states.
use crate::{
    backend::Device,
    live::{Event, Work},
    products::{self, Product},
};
use gulikit_core::profile::UsbId;
use gulikit_core::{
    identity::{
        IdentificationReport, SHARED_RUNTIME_ZHIXU_USB, SHARED_UPDATE_BLUETOOTH_USB,
        SHARED_UPDATE_MAIN_USB, UsbDeviceObservation,
    },
    package::{Component, Model, PackageInfo, catalog},
    update::{Outcome, Progress, TransferRecord, Verification, verify_restart},
    version::{BT_SIGNATURE, MainVersion, VersionDecision, VersionPolicy, bluetooth_info},
};
use gulikit_platform::discovery::{NativeCandidate, identify_gulikit_devices};
use gulikit_updater::updater::{
    self, Attachment, Attempt, Inspection, PriorAttempt, Readback, ReceiptIdentity,
    VerificationTransfer,
};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

#[derive(Clone, Copy, Debug, Default)]
pub enum Profile {
    #[default]
    Normal,
    Current,
    Newer,
    IdentityFailure,
    TransferFailure,
    VerificationFailure,
    UnknownVersion,
}
#[derive(Clone, Copy, Debug)]
pub enum SamplePackage {
    Matching,
    WrongModel,
    WrongComponent,
    LongFilename,
}

/// Simulated read-only USB identification results.
#[derive(Clone, Copy, Debug)]
pub enum UsbSample {
    None,
    Identified,
    SharedId,
    Conflicting,
    TwoDevices,
}

/// Classify simulated USB observations through the real identification catalog.
#[must_use]
pub fn usb_sample(sample: UsbSample) -> IdentificationReport {
    let observe =
        |ancestor, usb: UsbId, product: Option<&str>, volume: Option<&str>| UsbDeviceObservation {
            ancestor,
            generation: 1,
            usb,
            manufacturer: None,
            product_string: product.map(Into::into),
            bcd_device: None,
            storage_vendor: None,
            storage_product: None,
            volume_label: volume.map(Into::into),
        };
    let shared = observe(2, SHARED_RUNTIME_ZHIXU_USB, None, None);
    let observations = match sample {
        UsbSample::None => vec![],
        UsbSample::Identified => vec![observe(
            1,
            SHARED_RUNTIME_ZHIXU_USB,
            Some("GuliKit KK3 Pro"),
            None,
        )],
        UsbSample::SharedId => vec![shared],
        UsbSample::Conflicting => vec![observe(
            3,
            SHARED_UPDATE_BLUETOOTH_USB,
            None,
            Some("GuliKitPC05"),
        )],
        UsbSample::TwoDevices => vec![
            observe(4, SHARED_UPDATE_MAIN_USB, None, Some("GuliKitPC05")),
            shared,
        ],
    };
    identify_gulikit_devices(&observations)
}

pub struct DemoDevice {
    product: Product,
    profile: Profile,
    generation: u64,
    versions: [String; 2],
    selected: Option<(PathBuf, PackageInfo)>,
    attempt: Option<(PathBuf, PriorAttempt)>,
    wait: Box<dyn FnMut(Duration) + Send>,
}
impl Default for DemoDevice {
    fn default() -> Self {
        Self::with_transfer_wait(std::thread::sleep)
    }
}
impl DemoDevice {
    /// Supply a controlled wait for deterministic tests of transfer and cancellation.
    pub fn with_transfer_wait(wait: impl FnMut(Duration) + Send + 'static) -> Self {
        Self {
            product: products::kk3_max(),
            profile: Profile::Normal,
            generation: 7,
            versions: installed_versions(products::kk3_max(), Profile::Normal),
            selected: None,
            attempt: None,
            wait: Box::new(wait),
        }
    }
}
fn index(component: Component) -> usize {
    match component {
        Component::Main => 0,
        Component::Bluetooth => 1,
    }
}
fn release(component: Component) -> &'static gulikit_core::package::Release {
    catalog()
        .iter()
        .find(|r| r.model == Model::Kk3Max && r.component == component)
        .expect("supported demo component")
}

const COMPONENTS: [Component; 2] = [Component::Main, Component::Bluetooth];

/// Version offered by the simulated package. The KK3 Max uses its reviewed release;
/// other products use the last `major.minor` in their catalog update notes.
fn sample_target(product: Product, component: Component) -> String {
    if products::is_hardware_verified(product) {
        return release(component).version.into();
    }
    products::component_spec(product, component)
        .into_iter()
        .flat_map(|spec| {
            spec.update_notes
                .split(|c: char| !(c.is_ascii_digit() || c == '.'))
        })
        .map(|text| text.trim_matches('.'))
        .rfind(|text| {
            text.split_once('.').is_some_and(|(major, minor)| {
                !minor.contains('.')
                    && major.parse::<u16>().is_ok_and(|value| value > 0)
                    && (component == Component::Main || minor.len() == 2)
            })
        })
        .unwrap_or("1.10")
        .into()
}

fn installed_versions(product: Product, profile: Profile) -> [String; 2] {
    COMPONENTS.map(|component| {
        let target = sample_target(product, component);
        let (major, minor) = target.split_once('.').unwrap_or((&target, "0"));
        let major: u16 = major.parse().unwrap_or(1);
        let width = minor.len();
        let minor: u16 = minor.parse().unwrap_or(0);
        let (major, minor) = match profile {
            Profile::Current => (major, minor),
            Profile::Newer => (major + 1, 0),
            _ if minor > 0 => (major, minor - 1),
            _ => (major - 1, 9),
        };
        format!("{major}.{minor:0width$}")
    })
}

impl DemoDevice {
    /// Attach the simulated unit for `product`, discarding any other product's state.
    fn attach(&mut self, product: Product) {
        if self.product != product {
            self.product = product;
            self.selected = None;
            self.attempt = None;
            self.generation += 1;
            self.versions = installed_versions(product, self.profile);
        }
    }

    fn target(&self, component: Component) -> NativeCandidate {
        NativeCandidate {
            ancestor: 42,
            generation: self.generation,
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
        }
    }
    fn observe(&self, component: Component, confirmed: bool) -> Result<Inspection, String> {
        if !confirmed && !self.target(component).has_known_usb_ids(component) {
            return Err("The simulated device did not confirm its model. Writing refused.".into());
        }
        match self.profile {
            Profile::IdentityFailure => {
                return Err(
                    "The simulated device did not confirm its model. Writing refused.".into(),
                );
            }
            Profile::UnknownVersion => {
                return Err("Unknown installed version. Writing refused.".into());
            }
            _ => {}
        }
        let version = self.versions[index(component)].as_str();
        let (raw, decision) = match component {
            Component::Main => {
                let raw = format!("www.gulikit.com\nversion {version}\n").into_bytes();
                let decision = MainVersion::parse(&raw)
                    .map_err(|e| e.to_string())?
                    .decision();
                (raw, decision)
            }
            Component::Bluetooth => {
                let mut raw = BT_SIGNATURE.to_vec();
                let number: u16 = version
                    .replace('.', "")
                    .parse()
                    .map_err(|_| "Invalid simulated version")?;
                raw.extend(number.to_le_bytes());
                raw.extend([0, 0]);
                let decision = bluetooth_info(&raw).map_err(|e| e.to_string())?.decision();
                (raw, decision)
            }
        };
        Ok(Inspection {
            component,
            installed_version: version.into(),
            decision,
            raw_version_bytes: raw,
            qualified_bot_lun: (component == Component::Bluetooth).then_some(0),
            cleanup_errors: vec![],
            target: self.target(component),
            identity_provenance: "simulated device",
        })
    }
    fn select(&mut self, component: Component, sample: SamplePackage) -> Result<Event, String> {
        let verified = products::is_hardware_verified(self.product);
        let version = sample_target(self.product, component);
        let release = release(component);
        let archive = if verified {
            release.archive.to_owned()
        } else {
            format!(
                "Simulated_{}_V{version}.zip",
                products::short_name(self.product).replace(' ', "_")
            )
        };
        let name = match sample {
            SamplePackage::WrongModel | SamplePackage::WrongComponent => {
                self.selected = None;
                return Err("This package is for a different model or component.".into());
            }
            SamplePackage::LongFilename => format!(
                "GuliKit_{}_official_firmware_backup_downloaded_from_the_vendor_website_2026-10-17_{archive}",
                products::short_name(self.product).replace(' ', "_")
            ),
            SamplePackage::Matching => archive,
        };
        let path = PathBuf::from(name);
        // The package type only models the KK3 Max; the simulator never leaves memory,
        // and the native backend refuses every other product before reading a package.
        let info = PackageInfo {
            model: Model::Kk3Max,
            product_id: None,
            component,
            version,
            payload_size: if component == Component::Main {
                51_500
            } else {
                345_088
            },
            payload_sha256: "simulated payload; no firmware bytes".into(),
            archive_sha256: release.archive_sha256.into(),
            source_url: release.source_url.into(),
            member: release.member.into(),
            archive_selection: None,
        };
        self.selected = Some((path.clone(), info.clone()));
        Ok(Event::Package { path, info })
    }
    fn transfer(
        &mut self,
        component: Component,
        attachment: Attachment,
        confirmed: bool,
        policy: VersionPolicy,
        cancelled: &AtomicBool,
        emit: &mut dyn FnMut(Event),
    ) -> Result<Event, String> {
        updater::check_attachment(Some(attachment), &self.target(component))?;
        if !confirmed {
            return Err("Simulated controller identity is not confirmed.".into());
        }
        let (_, package) = self
            .selected
            .as_ref()
            .ok_or("Select a simulated package first")?;
        let installed = self.versions[index(component)].as_str();
        if package
            .decision_for_installed(installed, policy)
            .map_err(|error| error.to_string())?
            != VersionDecision::Eligible
        {
            return Err("Installed version does not permit an update.".into());
        }
        let transfer = simulate_transfer(
            package.payload_size,
            self.profile,
            &mut self.wait,
            cancelled,
            emit,
        );
        if transfer.outcome == Outcome::TransferCompletedAwaitingVerification {
            match self.profile {
                Profile::VerificationFailure => {}
                _ => self.versions[index(component)] = sample_target(self.product, component),
            }
        }
        let result = Attempt {
            event: "attempt_result",
            schema_version: 1,
            record_finalized: true,
            target: self.target(component),
            package: package.clone(),
            operator_action: updater::operator_action(component, transfer.outcome),
            transfer,
        };
        self.record_attempt(result)
    }
    fn record_attempt(&mut self, result: Attempt) -> Result<Event, String> {
        let record = PathBuf::from(format!("demo-attempt-{}.jsonl", self.generation));
        self.attempt = Some((
            record.clone(),
            PriorAttempt {
                component: result.package.component,
                outcome: result.transfer.outcome,
                generation: self.generation,
                record: serde_json::to_value(&result).map_err(|e| e.to_string())?,
                expected_version: result.package.version.clone(),
            },
        ));
        Ok(Event::Transferred { record, result })
    }
    fn verify(
        &mut self,
        path: PathBuf,
        confirmed: bool,
        same_controller: bool,
        expected_receipt: &ReceiptIdentity,
    ) -> Result<Event, String> {
        let (_, attempt) = self
            .attempt
            .as_ref()
            .filter(|(record, _)| *record == path)
            .ok_or("No matching simulated attempt")?;
        attempt.require_verifiable()?;
        attempt.require_identity(expected_receipt)?;
        // A new simulated attachment models the user's explicit reconnect in demo mode.
        self.generation += 1;
        let read = self.observe(attempt.component, confirmed)?;
        let observation = Verification {
            component: attempt.component,
            previous_generation: attempt.generation,
            generation: self.generation,
            same_unit_confirmed: same_controller,
            model_confirmed: confirmed || read.target.has_known_usb_ids(attempt.component),
            version: read.installed_version,
            expected_version: attempt.expected_version.clone(),
        };
        let outcome = verify_restart(attempt.outcome, &observation);
        Ok(Event::Verified(Readback {
            event: "verification_result",
            schema_version: 1,
            source_attempt: path,
            verification: Some(observation),
            raw_version_bytes: Some(read.raw_version_bytes),
            qualified_bot_lun: read.qualified_bot_lun,
            target: read.target,
            same_unit_association: "simulated same controller",
            transfer: VerificationTransfer {
                outcome,
                error: None,
                cleanup_errors: vec![],
            },
        }))
    }
}
fn simulate_transfer(
    total: usize,
    profile: Profile,
    wait: &mut dyn FnMut(Duration),
    cancelled: &AtomicBool,
    emit: &mut dyn FnMut(Event),
) -> TransferRecord {
    let mut transfer = TransferRecord::default();
    let step = total.div_ceil(32);
    for confirmed in (0..total)
        .step_by(step)
        .map(|offset| (offset + step).min(total))
    {
        let connection_lost = match profile {
            Profile::TransferFailure => transfer.bytes_submitted > 0,
            _ => false,
        };
        if cancelled.load(Ordering::Acquire) || connection_lost {
            transfer.outcome = Outcome::OutcomeUnknown;
            transfer.error = Some("Simulated connection loss after possible submission.".into());
            break;
        }
        transfer.bytes_submitted = confirmed;
        transfer.bytes_confirmed = confirmed;
        emit(Event::Progress(Progress {
            submitted: confirmed,
            confirmed,
            total,
        }));
        wait(Duration::from_millis(80));
    }
    if transfer.bytes_confirmed == total {
        transfer.outcome = Outcome::TransferCompletedAwaitingVerification;
    }
    transfer
}

impl Device for DemoDevice {
    fn run(
        &mut self,
        work: Work,
        cancelled: &AtomicBool,
        emit: &mut dyn FnMut(Event),
    ) -> Result<Event, String> {
        if cancelled.load(Ordering::Acquire) {
            return Ok(Event::Cancelled);
        }
        match work {
            Work::Inspect {
                product,
                component,
                confirmed,
            } => {
                self.attach(product);
                self.observe(component, confirmed).map(Event::Inspected)
            }
            Work::ChoosePackage { product, component } => {
                self.attach(product);
                self.select(component, SamplePackage::Matching)
            }
            Work::ChooseSample {
                product,
                component,
                sample,
            } => {
                self.attach(product);
                self.select(component, sample)
            }
            Work::ConfigureDemo {
                product,
                component,
                profile,
            } => {
                self.product = product;
                self.profile = profile;
                self.selected = None;
                self.attempt = None;
                self.generation += 1;
                self.versions = installed_versions(product, profile);
                self.observe(component, true).map(Event::Inspected)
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
                if self.product != product
                    || self.selected.as_ref().is_none_or(|(selected, info)| {
                        selected != &path
                            || info.component != component
                            || *info != expected_package
                    })
                {
                    return Err("Simulated package changed since selection.".into());
                }
                self.transfer(component, attachment, confirmed, policy, cancelled, emit)
            }
            Work::Verify {
                attempt,
                confirmed,
                same_controller,
                expected_receipt,
            } => self.verify(attempt, confirmed, same_controller, &expected_receipt),
            Work::OpenAttempt if !products::is_hardware_verified(self.product) => {
                Err("Simulated records can be reopened for the KK3 Max only.".into())
            }
            Work::OpenAttempt => {
                let (path, result) = self
                    .attempt
                    .as_ref()
                    .ok_or("No simulated attempt recorded")?;
                Ok(Event::Prior {
                    path: path.clone(),
                    prior: PriorAttempt {
                        component: result.component,
                        outcome: result.outcome,
                        generation: result.generation,
                        record: result.record.clone(),
                        expected_version: result.expected_version.clone(),
                    },
                })
            }
            Work::Shutdown => Ok(Event::Cancelled),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live::LiveApp;

    #[test]
    fn every_catalog_component_completes_the_simulated_update() {
        use crate::Page;
        for product in gulikit_core::identity::DeviceCatalog::shared().entries() {
            for spec in product.components {
                let component = products::component_slot(&spec.component);
                let label = format!("{} {component}", product.id);
                let mut device = DemoDevice::with_transfer_wait(|_| {});
                let mut app = LiveApp::for_product(product);
                let cancelled = AtomicBool::new(false);
                app.select_component(component);
                let mut step = |app: &mut LiveApp, work: Option<Work>| {
                    let work = work.unwrap_or_else(|| panic!("{label}: no work"));
                    let event = device
                        .run(work, &cancelled, &mut |event| app.accept(event))
                        .unwrap_or_else(|error| panic!("{label}: {error}"));
                    app.accept(event);
                };
                let work = app.connect();
                step(&mut app, work);
                let work = app.choose_package();
                step(&mut app, work);
                assert!(app.can_update(), "{label}");
                let work = app.start();
                step(&mut app, work);
                assert_eq!(app.view().page, Page::Restart, "{label}");
                let work = app.primary();
                step(&mut app, work);
                assert_eq!(app.view().page, Page::Verified, "{label}");
                assert_eq!(app.view().product, product);
            }
        }
    }

    #[test]
    fn changed_receipt_is_rejected_before_simulated_reconnection() {
        for changed_field in ["component", "outcome", "generation", "version"] {
            let mut device = DemoDevice::with_transfer_wait(|_| {});
            let mut app = LiveApp::default();
            let cancelled = AtomicBool::new(false);
            app.confirm_model(true);
            let work = app.connect().unwrap();
            app.accept(device.run(work, &cancelled, &mut |_| {}).unwrap());
            let work = app.choose_package().unwrap();
            app.accept(device.run(work, &cancelled, &mut |_| {}).unwrap());
            let work = app.start().unwrap();
            let event = device
                .run(work, &cancelled, &mut |event| app.accept(event))
                .unwrap();
            app.accept(event);
            let verification = app.primary().unwrap();
            let (_, prior) = device.attempt.as_mut().unwrap();
            match changed_field {
                "component" => prior.component = Component::Bluetooth,
                "outcome" => prior.outcome = Outcome::TransferSubmittedPendingCompletion,
                "generation" => prior.generation += 10,
                "version" => prior.expected_version = "5.8".into(),
                _ => unreachable!(),
            }
            let generation = device.generation;
            assert!(
                device.run(verification, &cancelled, &mut |_| {}).is_err(),
                "{changed_field}"
            );
            assert_eq!(device.generation, generation, "{changed_field}");
        }
    }
}
