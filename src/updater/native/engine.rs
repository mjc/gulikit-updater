use super::super::{
    ApplicationError as AppError, Attachment, IDENTITY_PROVENANCE, PriorAttempt, ReceiptIdentity,
    Request, check_attachment, operator_action, same_unit_association,
};
use super::{
    inspect_retaining_port, prepare_retained_port, prepare_retained_verification,
    read_verification_receipt, read_with_cleanup, record_path,
};
use gulikit_core::{
    identity::{ComponentSpec, DeviceCatalog, UpdateTransport},
    ns35::{NS35_BOOTLOADER_VID_PID, Ns35Error, Ns35FlashReport, Ns35Port, Ns35Version},
    package::{Component, PackageInfo, VerifiedPackage},
    profile::ComponentKind,
    update::{
        BluetoothPort, MainPort, Outcome, Progress, TransferRecord, Verification,
        update_bluetooth_with_progress, update_main_untested_with_progress,
        update_main_with_progress, verify_restart,
    },
    version::{BT_SIGNATURE, BluetoothVersion, MainVersion, VersionDecision, VersionPolicy},
};
use gulikit_platform::{
    acquisition::AcquisitionError,
    discovery::{GuliTxtReadError, NativeCandidate, Snapshot},
    journal::{ReceiptOwner, Recorded, write_event},
};
use serde_json::{Value, json};
use std::{fs::File, path::Path};

pub(in crate::updater) trait NativeSession<H: NativeHost>: Sized {
    fn target(&self) -> &NativeCandidate;
    fn create_record(&mut self, path: &Path) -> Result<File, String>;
    fn main(self) -> Result<H::MainSession, String>;
    fn bluetooth(self) -> Result<H::BluetoothSession, AcquisitionError>;
}

pub(in crate::updater) trait NativeMainPort: MainPort {
    fn target(&self) -> &NativeCandidate;
    fn with_untested(self, untested: bool) -> Self;
    fn read_version_classified(&mut self) -> Result<Vec<u8>, GuliTxtReadError>;
}

pub(in crate::updater) trait NativeBluetoothPort: BluetoothPort {
    fn target(&self) -> &NativeCandidate;
    fn create_record(&mut self, path: &Path) -> Result<File, String>;
    fn read_info(&mut self) -> Result<Vec<u8>, String>;
    fn surrender(self);
}

pub(in crate::updater) trait NativeNs35Candidate: Clone + PartialEq {
    fn vendor(&self) -> u16;
    fn to_native_candidate(&self) -> NativeCandidate;
}

pub(in crate::updater) trait NativeHost: Sized {
    const REQUIRES_MAIN_LEASE: bool;

    type Session: NativeSession<Self>;
    type MainSession: NativeMainPort;
    type BluetoothSession: NativeBluetoothPort;
    type Ns35Candidate: NativeNs35Candidate;
    type Ns35Port: Ns35Port;
    type Lease;

    fn discover() -> Result<Snapshot, String>;
    fn open_session(confirmed: bool, component: Component) -> Result<Self::Session, String>;
    fn open_main_worker(
        confirmed: bool,
        component: Component,
        lease: Self::Lease,
    ) -> Result<Self::Session, String>;
    fn discover_ns35() -> Result<Vec<Self::Ns35Candidate>, String>;
    fn open_ns35(candidate: &Self::Ns35Candidate) -> Result<Self::Ns35Port, String>;
    fn acquire_lock() -> Result<Self::Lease, String>;
    fn create_host_record(path: &Path) -> Result<File, String>;
    fn read_attempt(path: &Path) -> Result<Vec<u8>, String>;
    fn finalize_record(file: &mut File, owner: Option<ReceiptOwner>, event: Value) -> Value;

    fn dispatch_interactive_fallback(
        request: Request,
        receipt_owner: Option<ReceiptOwner>,
        cancelled: &mut dyn FnMut() -> bool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<Value, AppError> {
        execute::<Self>(request, None, receipt_owner, cancelled, progress)
    }
}

pub(in crate::updater) struct Interactive<H: NativeHost> {
    inspected: Option<H::BluetoothSession>,
    receipt_owner: Option<ReceiptOwner>,
}

impl<H: NativeHost> Default for Interactive<H> {
    fn default() -> Self {
        Self {
            inspected: None,
            receipt_owner: None,
        }
    }
}

impl<H: NativeHost> Interactive<H> {
    pub(in crate::updater) fn with_receipt_owner(receipt_owner: Option<ReceiptOwner>) -> Self {
        Self {
            inspected: None,
            receipt_owner,
        }
    }

    fn probe_bluetooth(
        &mut self,
        confirm_ns39: bool,
        product_id: Option<&str>,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> Result<Value, AppError> {
        let spec = resolve_component_spec(product_id, Component::Bluetooth)?;
        if let Some(spec) = spec {
            enforce_transport(spec, Component::Bluetooth, false)?;
        }
        let expected_signature = spec
            .and_then(|spec| spec.bt_signature)
            .unwrap_or(BT_SIGNATURE);
        let (port, raw) = inspect_retaining_port(
            &mut self.inspected,
            || Ok(H::open_session(confirm_ns39, Component::Bluetooth)?.bluetooth()?),
            |port| {
                let raw = port.read_info()?;
                BluetoothVersion::parse_with_signature(&raw, &expected_signature)
                    .map_err(|error| error.to_string())?;
                Ok(raw)
            },
            BluetoothPort::finish,
            cancelled,
        )?;
        let version = BluetoothVersion::parse_with_signature(&raw, &expected_signature)
            .map_err(|error| error.to_string())?;
        Ok(json!({
            "component": Component::Bluetooth,
            "installed_version": version.to_string(),
            "decision": version.decision(),
            "raw_version_bytes": raw,
            "qualified_bot_lun": port.qualified_lun(),
            "cleanup_errors": [],
            "target": port.target(),
            "identity_provenance": IDENTITY_PROVENANCE,
        }))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Forwards the unpacked Bluetooth Request::Update fields with callbacks."
    )]
    fn update_bluetooth(
        &mut self,
        package: &VerifiedPackage,
        record: &Path,
        expected_attachment: Option<Attachment>,
        policy: VersionPolicy,
        product_id: Option<&str>,
        cancelled: &mut dyn FnMut() -> bool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<Value, AppError> {
        if let Some(spec) = resolve_component_spec(product_id, Component::Bluetooth)? {
            enforce_transport(spec, Component::Bluetooth, false)?;
            spec.check_firmware_filename(&package.info().member)?;
        }
        let (port, (target, mut journal)) = prepare_retained_port(&mut self.inspected, |port| {
            let target = port.target().clone();
            check_attachment(expected_attachment, &target)?;
            port.check_session()?;
            let mut journal = port.create_record(record).map_err(AppError::host_io)?;
            start_attempt(&mut journal, &target, package.info(), policy, false)?;
            Ok((target, journal))
        })?;
        let result = update_bluetooth_with_progress(
            &mut Recorded::new(port, &mut journal),
            package,
            policy,
            cancelled,
            progress,
        );
        Ok(finish_attempt::<H>(
            &mut journal,
            &target,
            package.info(),
            &result,
            self.receipt_owner,
            false,
        ))
    }

    pub(in crate::updater) fn execute(
        &mut self,
        request: Request,
        cancelled: &mut dyn FnMut() -> bool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<Value, AppError> {
        match request {
            Request::Probe {
                component: Component::Bluetooth,
                confirm_ns39,
                allow_missing_version_file: _,
                mass_storage_override: false,
                product_id,
            } => self.probe_bluetooth(confirm_ns39, product_id.as_deref(), cancelled),
            Request::Update {
                package,
                confirm_ns39: _,
                record,
                expected_attachment,
                policy,
                mass_storage_override: false,
                product_id,
                ..
            } if package.info().component == Component::Bluetooth => self.update_bluetooth(
                &package,
                &record,
                expected_attachment,
                policy,
                product_id.as_deref(),
                cancelled,
                progress,
            ),
            Request::Verify {
                attempt,
                record,
                confirm_ns39,
                confirm_same_controller,
                expected_receipt,
            } => verify_attempt::<H>(
                VerifyAttempt {
                    attempt: &attempt,
                    record: &record,
                    confirm_ns39,
                    confirm_same_controller,
                    expected_receipt: expected_receipt.as_ref(),
                },
                cancelled,
                &mut self.inspected,
                self.receipt_owner,
            ),
            request => {
                if let Some(port) = self.inspected.take() {
                    port.surrender();
                }
                H::dispatch_interactive_fallback(request, self.receipt_owner, cancelled, progress)
            }
        }
    }
}

impl<H: NativeHost> Drop for Interactive<H> {
    fn drop(&mut self) {
        if let Some(port) = self.inspected.take() {
            port.surrender();
        }
    }
}

fn component_slot(kind: &ComponentKind) -> Component {
    match kind {
        ComponentKind::Bluetooth => Component::Bluetooth,
        ComponentKind::Main | ComponentKind::Other(_) => Component::Main,
    }
}

fn resolve_component_spec(
    product_id: Option<&str>,
    component: Component,
) -> Result<Option<&'static ComponentSpec>, String> {
    let Some(product_id) = product_id else {
        return Ok(None);
    };
    let entry = DeviceCatalog::shared()
        .get(product_id)
        .ok_or_else(|| format!("Unknown catalog product '{product_id}'"))?;
    let spec = entry
        .components
        .iter()
        .find(|spec| component_slot(&spec.component) == component)
        .ok_or_else(|| {
            format!(
                "{} has no {component} firmware component",
                entry.display_name
            )
        })?;
    Ok(Some(spec))
}

fn enforce_transport(
    spec: &ComponentSpec,
    component: Component,
    mass_storage_override: bool,
) -> Result<(), String> {
    let effective_mass_storage = component == Component::Main || mass_storage_override;
    match spec.transport {
        UpdateTransport::VendorUsbControl if mass_storage_override => Err(format!(
            "{} uses USB EP0 control transfers (343C:0000 / 1F29:0000), not a mass-storage drive",
            spec.component
        )),
        UpdateTransport::VendorUsbControl if component != Component::Main => Err(format!(
            "{} uses USB EP0 control transfers (343C:0000 / 1F29:0000), not Bluetooth SCSI BOT",
            spec.component
        )),
        UpdateTransport::MassStorageVolume if !effective_mass_storage => Err(format!(
            "{} uses a mass-storage update volume, not Vendor SCSI BOT",
            spec.component
        )),
        UpdateTransport::VendorScsiBot if effective_mass_storage => Err(format!(
            "{} uses Vendor SCSI BOT (8087:1024), not a mass-storage update volume",
            spec.component
        )),
        UpdateTransport::VendorUsbControl
        | UpdateTransport::MassStorageVolume
        | UpdateTransport::VendorScsiBot => Ok(()),
    }
}

fn select_single_ns35<C: NativeNs35Candidate>(
    candidates: &[C],
    expected_attachment: Option<Attachment>,
) -> Result<C, String> {
    let candidate = match candidates {
        [] => {
            return Err(
                "No Switch 2 Dock (NS35) found on USB (expected 343C:0000 or 1F29:0000). Connect a USB data cable to the rear AC ADAPTER USB-C port."
                    .into(),
            );
        }
        [one] => one.clone(),
        many => {
            return Err(format!(
                "Found {} Switch 2 Dock (NS35) USB candidates (343C:0000 / 1F29:0000). Disconnect other docks or adapters so only one NS35 is connected.",
                many.len()
            ));
        }
    };
    let target = candidate.to_native_candidate();
    check_attachment(expected_attachment, &target)?;
    Ok(candidate)
}

fn is_ns35_spec(spec: Option<&ComponentSpec>) -> bool {
    spec.is_some_and(|spec| spec.transport == UpdateTransport::VendorUsbControl)
}

fn probe_ns35<H: NativeHost>(
    component: Component,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Value, AppError> {
    if cancelled() {
        return Err("Cancelled before NS35 inspection".into());
    }
    let _lock = H::acquire_lock()?;
    let candidate = select_single_ns35(&H::discover_ns35()?, None)?;
    if cancelled() {
        return Err("Cancelled before NS35 inspection".into());
    }
    let target = candidate.to_native_candidate();
    let mut port = H::open_ns35(&candidate)?;
    let version = gulikit_core::ns35::read_version(&mut port).map_err(|error| error.to_string())?;
    drop(port);
    Ok(json!({
        "component": component,
        "installed_version": version.to_string(),
        "decision": VersionDecision::Unknown,
        "raw_version_bytes": version.bytes.to_vec(),
        "qualified_bot_lun": Value::Null,
        "cleanup_errors": [],
        "target": target,
        "identity_provenance": IDENTITY_PROVENANCE,
    }))
}

fn ns35_progress_bytes(written: u32, total_chunks: u32, total: usize) -> usize {
    if written >= total_chunks {
        return total;
    }
    let total_u64 = u64::try_from(total).unwrap_or(u64::MAX);
    let scaled = total_u64.saturating_mul(u64::from(written)) / u64::from(total_chunks.max(1));
    usize::try_from(scaled).unwrap_or(total)
}

fn execute_ns35_update<H: NativeHost>(
    package: &VerifiedPackage,
    record: &Path,
    expected_attachment: Option<Attachment>,
    policy: VersionPolicy,
    receipt_owner: Option<ReceiptOwner>,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(Progress),
) -> Result<Value, AppError> {
    if cancelled() {
        return Err("Cancelled before NS35 update".into());
    }
    let _lock = H::acquire_lock()?;
    let candidate = select_single_ns35(&H::discover_ns35()?, expected_attachment)?;
    let target = candidate.to_native_candidate();
    let mut journal = H::create_host_record(record).map_err(AppError::host_io)?;
    let mut start = json!({
        "event": "attempt_started",
        "schema_version": 1,
        "version_policy": policy,
        "target": target,
        "package": package.info(),
        "transport": "vendor_usb_control",
        "identity_provenance": IDENTITY_PROVENANCE,
        "post_restart_association": "pending; generic ASL USB ID with no unique serial",
    });
    if candidate.vendor() == NS35_BOOTLOADER_VID_PID.0 {
        start["bootloader_mode"] = json!(true);
    }
    write_event(&mut journal, &start).map_err(AppError::host_io)?;

    let (expected_version, mut port) = match open_ns35_for_update::<H>(&candidate, package) {
        Ok(opened) => opened,
        Err(error) => {
            let result = TransferRecord {
                outcome: Outcome::Refused,
                version_policy: policy,
                error: Some(error),
                ..TransferRecord::default()
            };
            return Ok(finish_ns35_attempt::<H>(
                &mut journal,
                &target,
                package.info(),
                &result,
                receipt_owner,
            ));
        }
    };

    let total = package.info().payload_size;
    let mut last_bytes = 0usize;
    let mut progress_cb = |written: u32, total_chunks: u32| {
        let bytes = ns35_progress_bytes(written, total_chunks, total);
        last_bytes = bytes;
        progress(Progress {
            submitted: bytes,
            confirmed: bytes,
            total,
        });
    };

    let flash_result = gulikit_core::ns35::flash_ns35(
        &mut port,
        package.payload(),
        expected_version.as_ref(),
        &mut progress_cb,
        cancelled,
    );
    drop(port);

    Ok(finalize_ns35_flash::<H>(
        &mut journal,
        &candidate,
        &target,
        package.info(),
        policy,
        last_bytes,
        flash_result,
        receipt_owner,
    ))
}

fn open_ns35_for_update<H: NativeHost>(
    candidate: &H::Ns35Candidate,
    package: &VerifiedPackage,
) -> Result<(Option<Ns35Version>, H::Ns35Port), String> {
    let app_slice =
        gulikit_core::ns35::extract_app_payload(package.payload()).map_err(|e| e.to_string())?;
    let expected_version = gulikit_core::ns35::extract_release_version(app_slice).ok();
    let port = H::open_ns35(candidate)?;
    Ok((expected_version, port))
}

fn ns35_uncertain_reply(finalized: &Value, error: &str) -> Value {
    json!({
        "event": "attempt_supervision_result",
        "record_finalized": finalized["record_finalized"],
        "transfer": {"outcome": "outcome_unknown", "error": error},
    })
}

fn classify_ns35_error<C: NativeNs35Candidate>(
    candidate: &C,
    error: &Ns35Error,
) -> (Outcome, bool, String) {
    match error {
        Ns35Error::Cancelled => (Outcome::CancelledBeforeWrite, false, error.to_string()),
        Ns35Error::InvalidImageSize { .. }
        | Ns35Error::InvalidTrailerCrc { .. }
        | Ns35Error::VersionReadFailed(_)
        | Ns35Error::ShortVersionResponse { .. }
        | Ns35Error::InitFailed { .. } => (Outcome::Refused, false, error.to_string()),
        Ns35Error::VerifyTimeout { .. } if candidate.vendor() == NS35_BOOTLOADER_VID_PID.0 => (
            Outcome::OutcomeUnknown,
            true,
            format!(
                "{error}; bootloader mode (1F29:0000) may not auto-restart — unplug and replug the dock before verifying"
            ),
        ),
        Ns35Error::EraseFailed(_)
        | Ns35Error::CancelledDuringWrite { .. }
        | Ns35Error::WriteFailed { .. }
        | Ns35Error::VerifyMismatch { .. }
        | Ns35Error::VerifyTimeout { .. } => (Outcome::OutcomeUnknown, true, error.to_string()),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Finalizes the NS35 attempt record from the completed flash result and metadata."
)]
fn finalize_ns35_flash<H: NativeHost>(
    journal: &mut File,
    candidate: &H::Ns35Candidate,
    target: &NativeCandidate,
    package: &PackageInfo,
    policy: VersionPolicy,
    last_bytes: usize,
    flash_result: Result<Ns35FlashReport, Ns35Error>,
    receipt_owner: Option<ReceiptOwner>,
) -> Value {
    let total = package.payload_size;
    match flash_result {
        Ok(report) => {
            if let Err(error) = write_event(
                journal,
                &json!({"event": "ns35_flash_report", "schema_version": 1, "report": report}),
            ) {
                let result = TransferRecord {
                    outcome: Outcome::OutcomeUnknown,
                    version_policy: policy,
                    prewrite_version: Some(report.initial_version.to_string()),
                    bytes_submitted: total,
                    bytes_confirmed: total,
                    error: Some(error.clone()),
                    ..TransferRecord::default()
                };
                let finalized =
                    finish_ns35_attempt::<H>(journal, target, package, &result, receipt_owner);
                return ns35_uncertain_reply(&finalized, &error);
            }
            let result = TransferRecord {
                outcome: Outcome::TransferCompletedAwaitingVerification,
                version_policy: policy,
                prewrite_version: Some(report.initial_version.to_string()),
                bytes_submitted: total,
                bytes_confirmed: total,
                ..TransferRecord::default()
            };
            finish_ns35_attempt::<H>(journal, target, package, &result, receipt_owner)
        }
        Err(error) => {
            let (outcome, uncertain, message) = classify_ns35_error(candidate, &error);
            let bytes = if uncertain { last_bytes } else { 0 };
            let result = TransferRecord {
                outcome,
                version_policy: policy,
                bytes_submitted: bytes,
                bytes_confirmed: bytes,
                error: Some(message.clone()),
                ..TransferRecord::default()
            };
            let finalized =
                finish_ns35_attempt::<H>(journal, target, package, &result, receipt_owner);
            if uncertain {
                ns35_uncertain_reply(&finalized, &message)
            } else {
                finalized
            }
        }
    }
}

fn finish_ns35_attempt<H: NativeHost>(
    journal: &mut File,
    target: &NativeCandidate,
    package: &PackageInfo,
    result: &TransferRecord,
    receipt_owner: Option<ReceiptOwner>,
) -> Value {
    let action = operator_action(package.component, result.outcome);
    let record = json!({
        "event": "attempt_result",
        "schema_version": 1,
        "transport": "vendor_usb_control",
        "target": target,
        "package": package,
        "transfer": result,
        "operator_action": action,
    });
    H::finalize_record(journal, receipt_owner, record)
}

fn verify_ns35_attempt<H: NativeHost>(
    request: VerifyAttempt<'_>,
    prior: &PriorAttempt,
    cancelled: &mut dyn FnMut() -> bool,
    receipt_owner: Option<ReceiptOwner>,
) -> Result<Value, AppError> {
    if cancelled() {
        return Err("Cancelled before NS35 verification".into());
    }
    let _lock = H::acquire_lock()?;
    let candidate = select_single_ns35(&H::discover_ns35()?, None)?;
    let target = candidate.to_native_candidate();
    let mut journal = H::create_host_record(request.record).map_err(AppError::host_io)?;
    start_verification(
        &mut journal,
        request.attempt,
        &prior.record,
        &target,
        request.confirm_same_controller,
    )?;
    let read_result = if cancelled() {
        Err("Cancelled before NS35 version read".into())
    } else {
        H::open_ns35(&candidate).and_then(|mut port| {
            let result =
                gulikit_core::ns35::read_version(&mut port).map_err(|error| error.to_string());
            drop(port);
            result
        })
    };
    let (observation, raw_version_bytes, error) = match read_result {
        Ok(version) => (
            Some(Verification {
                component: prior.component,
                previous_generation: prior.generation,
                generation: target.generation,
                same_unit_confirmed: request.confirm_same_controller,
                model_confirmed: true,
                version: version.to_string(),
                expected_version: prior.expected_version.clone(),
            }),
            Some(version.bytes.to_vec()),
            None,
        ),
        Err(error) => (None, None, Some(error)),
    };
    let outcome = observation.as_ref().map_or(prior.outcome, |observation| {
        verify_restart(prior.outcome, observation)
    });
    let record = json!({
        "event": "verification_result",
        "schema_version": 1,
        "source_attempt": record_path(request.attempt),
        "verification": observation,
        "raw_version_bytes": raw_version_bytes,
        "qualified_bot_lun": Value::Null,
        "target": target,
        "same_unit_association": same_unit_association(request.confirm_same_controller),
        "transfer": {"outcome": outcome, "error": error, "cleanup_errors": []},
    });
    Ok(H::finalize_record(&mut journal, receipt_owner, record))
}

fn observed_volume_label(target: &NativeCandidate) -> Option<&str> {
    let mount = target.mount.as_ref()?;
    target
        .disks
        .iter()
        .find(|disk| disk.mount == *mount)
        .and_then(|disk| disk.volume_label.as_deref())
}

fn enforce_mass_storage_spec(
    spec: Option<&ComponentSpec>,
    target: &NativeCandidate,
) -> Result<(), String> {
    if let Some(spec) = spec {
        spec.check_volume_label(observed_volume_label(target))?;
    }
    Ok(())
}

fn fallback_missing_version(spec: Option<&ComponentSpec>, volume_label: Option<&str>) -> String {
    spec.zip(volume_label)
        .and_then(|(spec, label)| spec.extract_volume_label_version(label))
        .unwrap_or_else(|| "unknown".into())
}

fn start_attempt(
    journal: &mut File,
    target: &NativeCandidate,
    package: &PackageInfo,
    policy: VersionPolicy,
    mass_storage_override: bool,
) -> Result<(), AppError> {
    let mut event = json!({
        "event": "attempt_started",
        "schema_version": 1,
        "version_policy": policy,
        "target": target,
        "package": package,
        "identity_provenance": IDENTITY_PROVENANCE,
        "post_restart_association": "pending; no USB serial is available",
    });
    if mass_storage_override {
        event["transport"] = json!("mass_storage");
    }
    write_event(journal, &event).map_err(AppError::host_io)
}

fn finish_attempt<H: NativeHost>(
    journal: &mut File,
    target: &NativeCandidate,
    package: &PackageInfo,
    result: &TransferRecord,
    receipt_owner: Option<ReceiptOwner>,
    mass_storage_override: bool,
) -> Value {
    let action = operator_action(package.component, result.outcome);
    let mut record = json!({
        "event": "attempt_result",
        "schema_version": 1,
        "target": target,
        "package": package,
        "transfer": result,
        "operator_action": action,
    });
    if mass_storage_override {
        record["transport"] = json!("mass_storage");
    }
    H::finalize_record(journal, receipt_owner, record)
}

pub(in crate::updater) fn execute<H: NativeHost>(
    request: Request,
    main_lease: Option<H::Lease>,
    receipt_owner: Option<ReceiptOwner>,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(Progress),
) -> Result<Value, AppError> {
    match request {
        Request::Devices => Ok(json!({
            "discovery": H::discover()?,
            "coverage": "Observed GuliKit update profiles and correlated GuliKit volumes. Put only one device in update mode; future unknown identities may not be recognized.",
        })),
        Request::Probe {
            component,
            confirm_ns39,
            allow_missing_version_file,
            mass_storage_override,
            product_id,
        } => probe::<H>(
            component,
            confirm_ns39,
            allow_missing_version_file,
            mass_storage_override,
            product_id.as_deref(),
            cancelled,
        ),
        update @ Request::Update { .. } => {
            execute_update::<H>(update, main_lease, receipt_owner, cancelled, progress)
        }
        Request::Verify {
            attempt,
            record,
            confirm_ns39,
            confirm_same_controller,
            expected_receipt,
        } => verify_attempt::<H>(
            VerifyAttempt {
                attempt: &attempt,
                record: &record,
                confirm_ns39,
                confirm_same_controller,
                expected_receipt: expected_receipt.as_ref(),
            },
            cancelled,
            &mut None,
            receipt_owner,
        ),
    }
}

fn execute_update<H: NativeHost>(
    request: Request,
    mut main_lease: Option<H::Lease>,
    receipt_owner: Option<ReceiptOwner>,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(Progress),
) -> Result<Value, AppError> {
    let Request::Update {
        package,
        confirm_ns39,
        record,
        expected_attachment,
        policy,
        allow_missing_version_file,
        mass_storage_override,
        product_id,
        ..
    } = request
    else {
        return Err("Expected Update request".into());
    };
    let component = package.info().component;
    let spec = resolve_component_spec(product_id.as_deref(), component)?;
    if let Some(spec) = spec {
        enforce_transport(spec, component, mass_storage_override)?;
        spec.check_firmware_filename(&package.info().member)?;
    }
    if is_ns35_spec(spec) {
        if main_lease.is_some() {
            return Err(
                "NS35 USB control update must not run under the Main filesystem worker".into(),
            );
        }
        return execute_ns35_update::<H>(
            &package,
            &record,
            expected_attachment,
            policy,
            receipt_owner,
            cancelled,
            progress,
        );
    }
    let transport_component = if mass_storage_override {
        Component::Main
    } else {
        component
    };
    if H::REQUIRES_MAIN_LEASE && transport_component == Component::Main && main_lease.is_none() {
        return Err("Main update requires the supervised filesystem worker".into());
    }
    let mut session = if let Some(lease) = main_lease.take() {
        H::open_main_worker(confirm_ns39, transport_component, lease)?
    } else {
        H::open_session(confirm_ns39, transport_component)?
    };
    let target = session.target().clone();
    check_attachment(expected_attachment, &target)?;
    if transport_component == Component::Main {
        enforce_mass_storage_spec(spec, &target)?;
    }
    let mut journal = session.create_record(&record).map_err(AppError::host_io)?;
    start_attempt(
        &mut journal,
        &target,
        package.info(),
        policy,
        mass_storage_override,
    )?;
    let result = transfer_package::<H>(
        session,
        &package,
        policy,
        allow_missing_version_file,
        mass_storage_override,
        spec,
        &mut journal,
        cancelled,
        progress,
    );
    Ok(finish_attempt::<H>(
        &mut journal,
        &target,
        package.info(),
        &result,
        receipt_owner,
        mass_storage_override,
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal dispatch carries explicit transport/untested flags alongside the journal and callbacks."
)]
fn transfer_package<H: NativeHost>(
    session: H::Session,
    package: &VerifiedPackage,
    policy: VersionPolicy,
    allow_missing_version_file: bool,
    mass_storage_override: bool,
    spec: Option<&ComponentSpec>,
    journal: &mut File,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(Progress),
) -> TransferRecord {
    let transport_component = if mass_storage_override {
        Component::Main
    } else {
        package.info().component
    };
    match transport_component {
        Component::Main => {
            if let Err(error) = enforce_mass_storage_spec(spec, session.target()) {
                return TransferRecord {
                    version_policy: policy,
                    error: Some(error),
                    ..TransferRecord::default()
                };
            }
            match session.main() {
                Ok(port) => {
                    let port = port.with_untested(allow_missing_version_file);
                    if allow_missing_version_file {
                        update_main_untested_with_progress(
                            &mut Recorded::new(port, &mut *journal),
                            package,
                            policy,
                            &mut *cancelled,
                            &mut *progress,
                        )
                    } else {
                        update_main_with_progress(
                            &mut Recorded::new(port, &mut *journal),
                            package,
                            policy,
                            &mut *cancelled,
                            &mut *progress,
                        )
                    }
                }
                Err(error) => TransferRecord {
                    version_policy: policy,
                    error: Some(error),
                    ..TransferRecord::default()
                },
            }
        }
        Component::Bluetooth => match session.bluetooth() {
            Ok(port) => update_bluetooth_with_progress(
                &mut Recorded::new(port, &mut *journal),
                package,
                policy,
                &mut *cancelled,
                &mut *progress,
            ),
            Err(error) => TransferRecord {
                version_policy: policy,
                error: Some(error.error),
                cleanup_errors: error.cleanup_errors,
                ..TransferRecord::default()
            },
        },
    }
}

fn parse_optional_main_version(raw: &[u8]) -> Result<(String, VersionDecision), String> {
    if raw.is_empty() {
        return Ok(("unknown".into(), VersionDecision::Unknown));
    }
    match MainVersion::parse(raw) {
        Ok(version) => Ok((version.to_string(), version.decision())),
        Err(_) if raw.is_ascii() && !raw.contains(&0) => {
            Ok(("unknown".into(), VersionDecision::Unknown))
        }
        Err(error) => Err(error.to_string()),
    }
}

fn read_untested_main_version<P: NativeMainPort>(
    port: &mut P,
    spec: Option<&ComponentSpec>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(Vec<u8>, String, VersionDecision, Vec<String>), AppError> {
    let (read, cleanup) = if cancelled() {
        (
            Err(GuliTxtReadError::CorruptGuliTxt(
                "Cancelled before version read".into(),
            )),
            MainPort::finish(port),
        )
    } else {
        let result = port.read_version_classified();
        let result = if cancelled() {
            Err(GuliTxtReadError::CorruptGuliTxt(match result {
                Ok(_) => "Cancelled during version read".into(),
                Err(error) => format!("Cancelled during version read; {error}"),
            }))
        } else {
            result
        };
        (result, MainPort::finish(port))
    };
    let cleanup_errors: Vec<_> = cleanup.err().into_iter().collect();
    match read {
        Ok(raw) => {
            let (version, decision) = parse_optional_main_version(&raw)
                .map_err(|error| AppError::from(error).with_cleanup(cleanup_errors.clone()))?;
            Ok((raw, version, decision, cleanup_errors))
        }
        Err(GuliTxtReadError::MissingGuliTxt) => {
            let version = fallback_missing_version(spec, observed_volume_label(port.target()));
            Ok((
                Vec::new(),
                version,
                VersionDecision::Unknown,
                cleanup_errors,
            ))
        }
        Err(GuliTxtReadError::CorruptGuliTxt(error)) => {
            Err(AppError::from(error).with_cleanup(cleanup_errors))
        }
    }
}

type ProbeOutcome = (
    NativeCandidate,
    Vec<u8>,
    String,
    VersionDecision,
    Option<u8>,
    Vec<String>,
);

fn probe_main<H: NativeHost>(
    confirm_ns39: bool,
    allow_missing_version_file: bool,
    spec: Option<&ComponentSpec>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ProbeOutcome, AppError> {
    let session = H::open_session(confirm_ns39, Component::Main)?;
    enforce_mass_storage_spec(spec, session.target())?;
    let mut port = session.main()?.with_untested(allow_missing_version_file);
    let target = port.target().clone();
    if allow_missing_version_file {
        let (raw, version, decision, cleanup_errors) =
            read_untested_main_version(&mut port, spec, cancelled)?;
        Ok((target, raw, version, decision, None, cleanup_errors))
    } else {
        let (raw, cleanup) = read_with_cleanup(
            &mut port,
            MainPort::read_version,
            MainPort::finish,
            cancelled,
        );
        let cleanup_errors: Vec<_> = cleanup.err().into_iter().collect();
        let raw =
            raw.map_err(|error| AppError::from(error).with_cleanup(cleanup_errors.clone()))?;
        let version = MainVersion::parse(&raw).map_err(|error| {
            AppError::from(error.to_string()).with_cleanup(cleanup_errors.clone())
        })?;
        Ok((
            target,
            raw,
            version.to_string(),
            version.decision(),
            None,
            cleanup_errors,
        ))
    }
}

fn probe_bluetooth<H: NativeHost>(
    confirm_ns39: bool,
    spec: Option<&ComponentSpec>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ProbeOutcome, AppError> {
    let port = H::open_session(confirm_ns39, Component::Bluetooth)?.bluetooth()?;
    let target = port.target().clone();
    let VersionReadback {
        raw,
        cleanup,
        qualified_lun,
    } = read_bluetooth_version(port, cancelled);
    let cleanup_errors: Vec<_> = cleanup.err().into_iter().collect();
    let raw = raw.map_err(|error| AppError::from(error).with_cleanup(cleanup_errors.clone()))?;
    let expected_signature = spec
        .and_then(|spec| spec.bt_signature)
        .unwrap_or(BT_SIGNATURE);
    let version =
        BluetoothVersion::parse_with_signature(&raw, &expected_signature).map_err(|error| {
            AppError::from(format!("{error}; raw={raw:02x?}")).with_cleanup(cleanup_errors.clone())
        })?;
    Ok((
        target,
        raw,
        version.to_string(),
        version.decision(),
        qualified_lun,
        cleanup_errors,
    ))
}

fn probe<H: NativeHost>(
    component: Component,
    confirm_ns39: bool,
    allow_missing_version_file: bool,
    mass_storage_override: bool,
    product_id: Option<&str>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Value, AppError> {
    let spec = resolve_component_spec(product_id, component)?;
    if let Some(spec) = spec {
        enforce_transport(spec, component, mass_storage_override)?;
    }
    if is_ns35_spec(spec) {
        return probe_ns35::<H>(component, cancelled);
    }
    let transport_component = if mass_storage_override {
        Component::Main
    } else {
        component
    };
    let (target, raw, version, decision, qualified_lun, cleanup_errors) = match transport_component
    {
        Component::Main => {
            probe_main::<H>(confirm_ns39, allow_missing_version_file, spec, cancelled)?
        }
        Component::Bluetooth => probe_bluetooth::<H>(confirm_ns39, spec, cancelled)?,
    };
    Ok(json!({
        "component": component,
        "installed_version": version,
        "decision": decision,
        "raw_version_bytes": raw,
        "qualified_bot_lun": qualified_lun,
        "cleanup_errors": cleanup_errors,
        "target": target,
        "identity_provenance": IDENTITY_PROVENANCE,
    }))
}

#[derive(Clone, Copy)]
struct VerifyAttempt<'a> {
    attempt: &'a Path,
    record: &'a Path,
    confirm_ns39: bool,
    confirm_same_controller: bool,
    expected_receipt: Option<&'a ReceiptIdentity>,
}

fn decode_verification_version(
    readback: Result<Vec<u8>, String>,
    transport_component: Component,
    allow_missing_version_file: bool,
    spec: Option<&ComponentSpec>,
    volume_label: Option<&str>,
) -> (Result<String, String>, Option<Vec<u8>>) {
    match readback {
        Ok(raw) => {
            let version = match transport_component {
                Component::Main if allow_missing_version_file && raw.is_empty() => {
                    Ok(fallback_missing_version(spec, volume_label))
                }
                Component::Main if allow_missing_version_file => {
                    parse_optional_main_version(&raw).map(|(version, _)| version)
                }
                Component::Main => MainVersion::parse(&raw)
                    .map(|version| version.to_string())
                    .map_err(|error| error.to_string()),
                Component::Bluetooth => {
                    let expected_signature = spec
                        .and_then(|spec| spec.bt_signature)
                        .unwrap_or(BT_SIGNATURE);
                    BluetoothVersion::parse_with_signature(&raw, &expected_signature)
                        .map(|version| version.to_string())
                        .map_err(|error| error.to_string())
                }
            };
            (version, Some(raw))
        }
        Err(error) => (Err(error), None),
    }
}

fn verify_attempt<H: NativeHost>(
    request: VerifyAttempt<'_>,
    cancelled: &mut dyn FnMut() -> bool,
    retained: &mut Option<H::BluetoothSession>,
    receipt_owner: Option<ReceiptOwner>,
) -> Result<Value, AppError> {
    let prior_attempt =
        read_verification_receipt(request.attempt, request.expected_receipt, H::read_attempt)?;
    let spec = resolve_component_spec(
        prior_attempt.record["package"]["product_id"].as_str(),
        prior_attempt.component,
    )?;
    if is_ns35_spec(spec) {
        if let Some(port) = retained.take() {
            port.surrender();
        }
        return verify_ns35_attempt::<H>(request, &prior_attempt, cancelled, receipt_owner);
    }
    let (component, expected_version, previous, generation) = (
        prior_attempt.component,
        prior_attempt.expected_version,
        prior_attempt.outcome,
        prior_attempt.generation,
    );
    let prior = prior_attempt.record;
    let allow_missing_version_file = spec.map_or_else(
        || prior["package"]["product_id"].is_string(),
        ComponentSpec::allows_missing_version_file,
    );
    let transport_component = if component == Component::Bluetooth
        && prior["transport"].as_str() == Some("mass_storage")
    {
        Component::Main
    } else {
        component
    };
    let (target, mut journal, readback) = open_verification_session::<H>(
        request,
        &prior,
        transport_component,
        allow_missing_version_file,
        spec,
        retained,
        cancelled,
    )?;
    let (version, raw_version_bytes) = decode_verification_version(
        readback.raw,
        transport_component,
        allow_missing_version_file,
        spec,
        observed_volume_label(&target),
    );
    let model_confirmed = request.confirm_ns39
        || target.has_known_usb_ids(transport_component)
        || (allow_missing_version_file
            && transport_component == Component::Main
            && target.main_volume_candidate
            && !target.conflicting_model);
    let (observation, error) = match version {
        Ok(version) => (
            Some(Verification {
                component,
                previous_generation: generation,
                generation: target.generation,
                same_unit_confirmed: request.confirm_same_controller,
                model_confirmed,
                version,
                expected_version,
            }),
            None,
        ),
        Err(error) => (None, Some(error)),
    };
    let outcome = observation.as_ref().map_or(previous, |observation| {
        verify_restart(previous, observation)
    });
    let cleanup_errors: Vec<_> = readback.cleanup.err().into_iter().collect();
    let record = json!({
        "event": "verification_result",
        "schema_version": 1,
        "source_attempt": record_path(request.attempt),
        "verification": observation,
        "raw_version_bytes": raw_version_bytes,
        "qualified_bot_lun": readback.qualified_lun,
        "target": target,
        "same_unit_association": same_unit_association(request.confirm_same_controller),
        "transfer": {"outcome": outcome, "error": error, "cleanup_errors": cleanup_errors},
    });
    Ok(H::finalize_record(&mut journal, receipt_owner, record))
}

fn open_verification_session<H: NativeHost>(
    request: VerifyAttempt<'_>,
    prior: &Value,
    transport_component: Component,
    allow_missing_version_file: bool,
    spec: Option<&ComponentSpec>,
    retained: &mut Option<H::BluetoothSession>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<(NativeCandidate, File, VersionReadback), AppError> {
    let retained = prepare_retained_verification(
        retained,
        transport_component,
        BluetoothPort::check_session,
        |port| {
            let target = port.target().clone();
            let mut journal = port
                .create_record(request.record)
                .map_err(AppError::host_io)?;
            start_verification(
                &mut journal,
                request.attempt,
                prior,
                &target,
                request.confirm_same_controller,
            )?;
            Ok((target, journal))
        },
        NativeBluetoothPort::surrender,
    )?;
    if let Some((port, (target, journal))) = retained {
        return Ok((target, journal, read_bluetooth_version(port, cancelled)));
    }
    let mut session = H::open_session(
        request.confirm_ns39 || allow_missing_version_file,
        transport_component,
    )?;
    if transport_component == Component::Main {
        enforce_mass_storage_spec(spec, session.target())?;
    }
    let target = session.target().clone();
    let mut journal = session
        .create_record(request.record)
        .map_err(AppError::host_io)?;
    start_verification(
        &mut journal,
        request.attempt,
        prior,
        &target,
        request.confirm_same_controller,
    )?;
    let readback = read_verification_version::<H>(
        session,
        transport_component,
        allow_missing_version_file,
        cancelled,
    );
    Ok((target, journal, readback))
}

fn start_verification(
    journal: &mut File,
    attempt: &Path,
    prior: &Value,
    target: &NativeCandidate,
    same_controller: bool,
) -> Result<(), AppError> {
    write_event(
        journal,
        &json!({
            "event": "verification_started",
            "schema_version": 1,
            "source_attempt": record_path(attempt),
            "prior_result": prior,
            "target": target,
            "same_unit_association": same_unit_association(same_controller),
        }),
    )
    .map_err(AppError::host_io)
}

struct VersionReadback {
    raw: Result<Vec<u8>, String>,
    cleanup: Result<(), String>,
    qualified_lun: Option<u8>,
}

fn read_verification_version<H: NativeHost>(
    session: H::Session,
    transport_component: Component,
    allow_missing_version_file: bool,
    cancelled: &mut dyn FnMut() -> bool,
) -> VersionReadback {
    match transport_component {
        Component::Main => match session.main() {
            Ok(mut port) => {
                let (raw, cleanup) = if allow_missing_version_file {
                    read_with_cleanup(
                        &mut port,
                        |port| match port.read_version_classified() {
                            Ok(raw) => Ok(raw),
                            Err(GuliTxtReadError::MissingGuliTxt) => Ok(Vec::new()),
                            Err(GuliTxtReadError::CorruptGuliTxt(error)) => Err(error),
                        },
                        MainPort::finish,
                        &mut *cancelled,
                    )
                } else {
                    read_with_cleanup(
                        &mut port,
                        MainPort::read_version,
                        MainPort::finish,
                        &mut *cancelled,
                    )
                };
                VersionReadback {
                    raw,
                    cleanup,
                    qualified_lun: None,
                }
            }
            Err(error) => VersionReadback {
                raw: Err(error),
                cleanup: Ok(()),
                qualified_lun: None,
            },
        },
        Component::Bluetooth => match session.bluetooth() {
            Ok(port) => read_bluetooth_version(port, cancelled),
            Err(error) => VersionReadback {
                raw: Err(error.error),
                cleanup: if error.cleanup_errors.is_empty() {
                    Ok(())
                } else {
                    Err(error.cleanup_errors.join("; "))
                },
                qualified_lun: None,
            },
        },
    }
}

fn read_bluetooth_version<P: NativeBluetoothPort>(
    mut port: P,
    cancelled: &mut dyn FnMut() -> bool,
) -> VersionReadback {
    let qualified_lun = port.qualified_lun();
    let (raw, cleanup) = read_with_cleanup(
        &mut port,
        NativeBluetoothPort::read_info,
        BluetoothPort::finish,
        cancelled,
    );
    VersionReadback {
        raw,
        cleanup,
        qualified_lun,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gulikit_core::{
        ns35::Ns35IoError,
        package::Model,
        update::{DestinationCreationError, SubmissionError},
    };
    use gulikit_platform::discovery::Disk;
    use std::{cell::RefCell, path::PathBuf, time::Duration};

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct FakeNs35Candidate {
        vendor: u16,
        product: u16,
    }

    impl NativeNs35Candidate for FakeNs35Candidate {
        fn vendor(&self) -> u16 {
            self.vendor
        }

        fn to_native_candidate(&self) -> NativeCandidate {
            NativeCandidate {
                ancestor: 77,
                generation: 1,
                main_volume_candidate: false,
                bluetooth_transport_candidate: false,
                observed_profile: true,
                conflicting_model: false,
                usb: Some(gulikit_platform::discovery::UsbIdentity {
                    vendor: self.vendor,
                    product: self.product,
                }),
                storage_identities: Vec::new(),
                disks: Vec::new(),
                mount: None,
            }
        }
    }

    struct FakeMainPort {
        target: NativeCandidate,
        untested: bool,
        version: Vec<u8>,
    }

    impl MainPort for FakeMainPort {
        fn prepare_write(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn read_version(&mut self) -> Result<Vec<u8>, String> {
            Ok(self.version.clone())
        }
        fn check_session(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn create_destination(&mut self, _member: &str) -> Result<(), DestinationCreationError> {
            Ok(())
        }
        fn write(&mut self, bytes: &[u8]) -> Result<usize, SubmissionError> {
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

    impl NativeMainPort for FakeMainPort {
        fn target(&self) -> &NativeCandidate {
            &self.target
        }
        fn with_untested(mut self, untested: bool) -> Self {
            self.untested = untested;
            self
        }
        fn read_version_classified(&mut self) -> Result<Vec<u8>, GuliTxtReadError> {
            Ok(self.version.clone())
        }
    }

    struct FakeBtPort {
        target: NativeCandidate,
        info: Vec<u8>,
    }

    impl BluetoothPort for FakeBtPort {
        fn qualified_lun(&self) -> Option<u8> {
            Some(0)
        }
        fn prepare_write(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn check_session(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn command(&mut self, _opcode: u8, _data: &[u8]) -> Result<Vec<u8>, SubmissionError> {
            Err(SubmissionError::before("unused in fake test"))
        }
        fn finish(&mut self) -> Result<(), String> {
            Ok(())
        }
    }

    impl NativeBluetoothPort for FakeBtPort {
        fn target(&self) -> &NativeCandidate {
            &self.target
        }
        fn create_record(&mut self, path: &Path) -> Result<File, String> {
            gulikit_platform::journal::create_host_record(path, &[])
        }
        fn read_info(&mut self) -> Result<Vec<u8>, String> {
            Ok(self.info.clone())
        }
        fn surrender(self) {
            HOST_STATE.with(|state| state.borrow_mut().bt_surrenders += 1);
        }
    }

    struct FakeSession {
        target: NativeCandidate,
    }

    impl<H: NativeHost> NativeSession<H> for FakeSession
    where
        H: NativeHost<MainSession = FakeMainPort, BluetoothSession = FakeBtPort>,
    {
        fn target(&self) -> &NativeCandidate {
            &self.target
        }
        fn create_record(&mut self, path: &Path) -> Result<File, String> {
            gulikit_platform::journal::create_host_record(path, &[])
        }
        fn main(self) -> Result<FakeMainPort, String> {
            Ok(FakeMainPort {
                target: self.target,
                untested: false,
                version: b"www.gulikit.com\r\nversion 5.8\r\n".to_vec(),
            })
        }
        fn bluetooth(self) -> Result<FakeBtPort, AcquisitionError> {
            Ok(FakeBtPort {
                target: self.target,
                info: HOST_STATE.with(|state| state.borrow().bt_info.clone()),
            })
        }
    }

    struct FakeNs35Port;

    impl Ns35Port for FakeNs35Port {
        fn control_in(
            &mut self,
            _request_type: u8,
            _request: u8,
            _value: u16,
            _index: u16,
            buf: &mut [u8],
            _timeout: Duration,
        ) -> Result<usize, Ns35IoError> {
            let reply = [0x01, 0x00, 0x7E, 0x10, 0, 0, 0, 0];
            let n = buf.len().min(reply.len());
            buf[..n].copy_from_slice(&reply[..n]);
            Ok(n)
        }
        fn control_out(
            &mut self,
            _request_type: u8,
            _request: u8,
            _value: u16,
            _index: u16,
            data: &[u8],
            _timeout: Duration,
        ) -> Result<usize, Ns35IoError> {
            Ok(data.len())
        }
        fn sleep(&mut self, _duration: Duration) {}
        fn reopen_after_restart(&mut self, _timeout: Duration) -> Result<(), Ns35IoError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct HostState {
        open_session_calls: usize,
        open_worker_calls: usize,
        fallback_calls: usize,
        bt_surrenders: usize,
        bt_info: Vec<u8>,
        ns35_candidates: Vec<FakeNs35Candidate>,
    }

    thread_local! {
        static HOST_STATE: RefCell<HostState> = RefCell::new(HostState::default());
    }

    fn reset_host_state(bt_info: Vec<u8>, ns35_candidates: Vec<FakeNs35Candidate>) {
        HOST_STATE.with(|state| {
            *state.borrow_mut() = HostState {
                bt_info,
                ns35_candidates,
                ..HostState::default()
            };
        });
    }

    enum SupervisedFakeHost {}
    enum DirectFakeHost {}

    macro_rules! impl_fake_host {
        ($ty:ty, $requires_lease:expr, $use_fallback:expr) => {
            impl NativeHost for $ty {
                const REQUIRES_MAIN_LEASE: bool = $requires_lease;
                type Session = FakeSession;
                type MainSession = FakeMainPort;
                type BluetoothSession = FakeBtPort;
                type Ns35Candidate = FakeNs35Candidate;
                type Ns35Port = FakeNs35Port;
                type Lease = ();

                fn discover() -> Result<Snapshot, String> {
                    Ok(Snapshot {
                        candidates: Vec::new(),
                        incomplete: Vec::new(),
                    })
                }
                fn open_session(
                    _confirmed: bool,
                    component: Component,
                ) -> Result<Self::Session, String> {
                    HOST_STATE.with(|state| state.borrow_mut().open_session_calls += 1);
                    Ok(FakeSession {
                        target: candidate_for(component),
                    })
                }
                fn open_main_worker(
                    _confirmed: bool,
                    component: Component,
                    _lease: Self::Lease,
                ) -> Result<Self::Session, String> {
                    HOST_STATE.with(|state| state.borrow_mut().open_worker_calls += 1);
                    Ok(FakeSession {
                        target: candidate_for(component),
                    })
                }
                fn discover_ns35() -> Result<Vec<Self::Ns35Candidate>, String> {
                    Ok(HOST_STATE.with(|state| state.borrow().ns35_candidates.clone()))
                }
                fn open_ns35(_candidate: &Self::Ns35Candidate) -> Result<Self::Ns35Port, String> {
                    Ok(FakeNs35Port)
                }
                fn acquire_lock() -> Result<Self::Lease, String> {
                    Ok(())
                }
                fn create_host_record(path: &Path) -> Result<File, String> {
                    gulikit_platform::journal::create_host_record(path, &[])
                }
                fn read_attempt(path: &Path) -> Result<Vec<u8>, String> {
                    gulikit_platform::journal::read_attempt(path)
                }
                fn finalize_record(
                    file: &mut File,
                    _owner: Option<ReceiptOwner>,
                    event: Value,
                ) -> Value {
                    gulikit_platform::journal::finalize_record(file, event)
                }
                fn dispatch_interactive_fallback(
                    request: Request,
                    receipt_owner: Option<ReceiptOwner>,
                    cancelled: &mut dyn FnMut() -> bool,
                    progress: &mut dyn FnMut(Progress),
                ) -> Result<Value, AppError> {
                    if $use_fallback {
                        HOST_STATE.with(|state| state.borrow_mut().fallback_calls += 1);
                        Ok(json!({"delegated": true}))
                    } else {
                        execute::<Self>(request, None, receipt_owner, cancelled, progress)
                    }
                }
            }
        };
    }

    impl_fake_host!(SupervisedFakeHost, true, true);
    impl_fake_host!(DirectFakeHost, false, false);

    fn candidate_for(component: Component) -> NativeCandidate {
        let mount = PathBuf::from("/Volumes/TEST");
        NativeCandidate {
            ancestor: 1,
            generation: 2,
            main_volume_candidate: component == Component::Main,
            bluetooth_transport_candidate: component == Component::Bluetooth,
            observed_profile: true,
            conflicting_model: false,
            usb: Some(gulikit_platform::discovery::UsbIdentity::for_update_mode(
                component,
            )),
            storage_identities: Vec::new(),
            disks: if component == Component::Main {
                vec![Disk {
                    bsd: "disk9".into(),
                    mount: mount.clone(),
                    writable: true,
                    volume_label: Some("GuliKit".into()),
                }]
            } else {
                Vec::new()
            },
            mount: (component == Component::Main).then_some(mount),
        }
    }

    fn candidate_with_label(label: Option<&str>) -> NativeCandidate {
        let mount = PathBuf::from("/Volumes/TEST");
        NativeCandidate {
            ancestor: 1,
            generation: 2,
            main_volume_candidate: true,
            bluetooth_transport_candidate: false,
            observed_profile: true,
            conflicting_model: false,
            usb: None,
            storage_identities: Vec::new(),
            disks: vec![Disk {
                bsd: "disk9".into(),
                mount: mount.clone(),
                writable: true,
                volume_label: label.map(str::to_owned),
            }],
            mount: Some(mount),
        }
    }

    fn dummy_bt_info() -> Vec<u8> {
        let mut raw = vec![0u8; 20];
        raw[..BT_SIGNATURE.len()].copy_from_slice(&BT_SIGNATURE);
        raw[16] = 0x33;
        raw
    }

    fn main_package() -> VerifiedPackage {
        let payload = vec![0u8; 51_500];
        VerifiedPackage::inspect_untested_local(
            &payload,
            "GuliKit_NS39_V5.9.bin",
            "ns39",
            None,
            Component::Main,
        )
        .unwrap()
    }

    fn ns35_package() -> VerifiedPackage {
        use gulikit_core::ns35::{
            APP_SLICE_OFFSET, FULL_IMAGE_SIZE, TRAILER_CRC_END, TRAILER_CRC_START, TRAILER_OFFSET,
            crc32_jamcrc,
        };
        let mut payload = vec![0u8; FULL_IMAGE_SIZE];
        let crc = crc32_jamcrc(
            &payload[APP_SLICE_OFFSET + TRAILER_CRC_START..APP_SLICE_OFFSET + TRAILER_CRC_END],
        );
        payload[APP_SLICE_OFFSET + TRAILER_OFFSET..APP_SLICE_OFFSET + TRAILER_OFFSET + 4]
            .copy_from_slice(&crc.to_le_bytes());
        VerifiedPackage::inspect_untested_local(
            &payload,
            "NS35_V00.00.7E.10.bin",
            "ns35",
            None,
            Component::Main,
        )
        .unwrap()
    }

    #[test]
    fn transport_and_volume_label_rules_are_enforced_from_component_spec() {
        let ns35 = resolve_component_spec(Some("ns35"), Component::Main)
            .unwrap()
            .unwrap();
        assert!(enforce_transport(ns35, Component::Main, false).is_ok());
        assert!(is_ns35_spec(Some(ns35)));
        let err = enforce_transport(ns35, Component::Main, true).unwrap_err();
        assert!(err.contains("EP0"), "{err}");
        let err = enforce_transport(ns35, Component::Bluetooth, false).unwrap_err();
        assert!(err.contains("EP0"), "{err}");

        let pc05 = resolve_component_spec(Some("pc05"), Component::Main)
            .unwrap()
            .unwrap();
        assert!(
            enforce_mass_storage_spec(Some(pc05), &candidate_with_label(Some("GuliKit"))).is_err()
        );
        assert!(
            enforce_mass_storage_spec(Some(pc05), &candidate_with_label(Some("GuliKitPC05")))
                .is_ok()
        );

        let ns68_bt = resolve_component_spec(Some("ns68"), Component::Bluetooth)
            .unwrap()
            .unwrap();
        assert!(enforce_transport(ns68_bt, Component::Bluetooth, true).is_ok());
        assert!(enforce_transport(ns68_bt, Component::Bluetooth, false).is_err());
        assert!(
            enforce_mass_storage_spec(Some(ns68_bt), &candidate_with_label(Some("GuliKit BT")))
                .is_ok()
        );

        let ns68_main = resolve_component_spec(Some("ns68"), Component::Main)
            .unwrap()
            .unwrap();
        assert!(
            enforce_mass_storage_spec(Some(ns68_main), &candidate_with_label(Some("GuliKit BT")))
                .is_err()
        );
        assert!(
            enforce_mass_storage_spec(Some(ns68_main), &candidate_with_label(Some("GuliKit")))
                .is_ok()
        );

        // CLI callers omitting product_id remain backward-compatible.
        assert!(
            resolve_component_spec(None, Component::Main)
                .unwrap()
                .is_none()
        );
        assert!(enforce_mass_storage_spec(None, &candidate_with_label(Some("GuliKit"))).is_ok());
    }

    #[test]
    fn missing_guli_txt_extracts_version_from_volume_label_when_supported() {
        let es = resolve_component_spec(Some("es"), Component::Main)
            .unwrap()
            .unwrap();
        assert_eq!(
            fallback_missing_version(Some(es), Some("GuliKit 4.8")),
            "4.8"
        );
        assert_eq!(
            fallback_missing_version(Some(es), Some("GuliKit")),
            "unknown"
        );

        let ns58 = resolve_component_spec(Some("ns58"), Component::Main)
            .unwrap()
            .unwrap();
        assert_eq!(
            fallback_missing_version(Some(ns58), Some("GuliKit V3.7")),
            "3.7"
        );

        let ns36 = resolve_component_spec(Some("ns36"), Component::Main)
            .unwrap()
            .unwrap();
        assert_eq!(
            fallback_missing_version(Some(ns36), Some("GuliKit 3.8")),
            "3.8"
        );

        let pc05 = resolve_component_spec(Some("pc05"), Component::Main)
            .unwrap()
            .unwrap();
        assert_eq!(
            fallback_missing_version(Some(pc05), Some("GuliKitPC05")),
            "unknown"
        );

        let (ver, raw) = decode_verification_version(
            Ok(Vec::new()),
            Component::Main,
            true,
            Some(es),
            Some("GuliKit 4.8"),
        );
        assert_eq!(ver.unwrap(), "4.8");
        assert_eq!(raw, Some(Vec::new()));
    }

    #[test]
    fn ns35_candidate_selection_and_progress_scaling_do_not_touch_mass_storage() {
        let one = FakeNs35Candidate {
            vendor: 0x343c,
            product: 0x0000,
        };
        let selected = select_single_ns35(std::slice::from_ref(&one), None).unwrap();
        assert_eq!(selected, one);
        let native = selected.to_native_candidate();
        assert!(!native.main_volume_candidate);
        assert!(!native.bluetooth_transport_candidate);
        assert_eq!(native.disks, [] as [Disk; 0]);
        assert!(native.mount.is_none());

        let err = select_single_ns35::<FakeNs35Candidate>(&[], None).unwrap_err();
        assert!(err.contains("343C:0000"), "{err}");
        assert!(err.contains("1F29:0000"), "{err}");

        let err = select_single_ns35(&[one.clone(), one.clone()], None).unwrap_err();
        assert!(err.contains("2 Switch 2 Dock"), "{err}");

        let wrong_attachment = Attachment {
            ancestor: 99,
            generation: 99,
        };
        assert!(select_single_ns35(&[one], Some(wrong_attachment)).is_err());

        assert_eq!(ns35_progress_bytes(0, 4096, 245_760), 0);
        assert_eq!(ns35_progress_bytes(2048, 4096, 245_760), 122_880);
        assert_eq!(ns35_progress_bytes(4096, 4096, 245_760), 245_760);
    }

    #[test]
    fn ns35_bootloader_timeout_classification_reports_unplug_guidance() {
        let bootloader = FakeNs35Candidate {
            vendor: NS35_BOOTLOADER_VID_PID.0,
            product: NS35_BOOTLOADER_VID_PID.1,
        };
        let (outcome, uncertain, message) = classify_ns35_error(
            &bootloader,
            &Ns35Error::VerifyTimeout {
                timeout: Duration::from_secs(10),
            },
        );
        assert_eq!(outcome, Outcome::OutcomeUnknown);
        assert!(uncertain);
        assert!(message.contains("1F29:0000"), "{message}");

        let normal = FakeNs35Candidate {
            vendor: 0x343c,
            product: 0x0000,
        };
        let (outcome, uncertain, message) = classify_ns35_error(&normal, &Ns35Error::Cancelled);
        assert_eq!(outcome, Outcome::CancelledBeforeWrite);
        assert!(!uncertain);
        assert!(message.contains("cancelled"), "{message}");
    }

    #[test]
    fn execute_enforces_main_lease_policy_and_rejects_ns35_worker_lease() {
        let dir = tempfile::tempdir().unwrap();
        let record = dir.path().join("attempt.jsonl");
        reset_host_state(Vec::new(), Vec::new());

        let err = execute::<SupervisedFakeHost>(
            Request::Update {
                archive: PathBuf::from("GuliKit_NS39_V5.9.bin"),
                package: main_package(),
                confirm_ns39: true,
                record: record.clone(),
                expected_attachment: None,
                policy: VersionPolicy::UpgradeOnly,
                allow_missing_version_file: false,
                mass_storage_override: false,
                product_id: Some("ns39".into()),
                product_model_code: None,
            },
            None,
            None,
            &mut || false,
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(
            err.message,
            "Main update requires the supervised filesystem worker"
        );

        let reply = execute::<DirectFakeHost>(
            Request::Update {
                archive: PathBuf::from("GuliKit_NS39_V5.9.bin"),
                package: main_package(),
                confirm_ns39: true,
                record,
                expected_attachment: None,
                policy: VersionPolicy::UpgradeOnly,
                allow_missing_version_file: false,
                mass_storage_override: false,
                product_id: Some("ns39".into()),
                product_model_code: None,
            },
            None,
            None,
            &mut || false,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(reply["event"], "attempt_result");
        HOST_STATE.with(|state| {
            assert_eq!(state.borrow().open_session_calls, 1);
            assert_eq!(state.borrow().open_worker_calls, 0);
        });

        let err = execute::<SupervisedFakeHost>(
            Request::Update {
                archive: PathBuf::from("NS35_V00.00.7E.10.bin"),
                package: ns35_package(),
                confirm_ns39: false,
                record: dir.path().join("ns35.jsonl"),
                expected_attachment: None,
                policy: VersionPolicy::UpgradeOnly,
                allow_missing_version_file: false,
                mass_storage_override: false,
                product_id: Some("ns35".into()),
                product_model_code: None,
            },
            Some(()),
            None,
            &mut || false,
            &mut |_| {},
        )
        .unwrap_err();
        assert_eq!(
            err.message,
            "NS35 USB control update must not run under the Main filesystem worker"
        );
    }

    #[test]
    fn interactive_surrenders_retained_bt_and_routes_fallback_per_host() {
        reset_host_state(dummy_bt_info(), Vec::new());
        let mut supervised = Interactive::<SupervisedFakeHost>::with_receipt_owner(None);
        let probe = supervised
            .execute(
                Request::Probe {
                    component: Component::Bluetooth,
                    confirm_ns39: true,
                    allow_missing_version_file: false,
                    mass_storage_override: false,
                    product_id: None,
                },
                &mut || false,
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(probe["component"], "bluetooth");
        assert_eq!(probe["qualified_bot_lun"], 0);
        assert!(supervised.inspected.is_some());

        let fallback = supervised
            .execute(Request::Devices, &mut || false, &mut |_| {})
            .unwrap();
        assert_eq!(fallback["delegated"], true);
        assert!(supervised.inspected.is_none());
        HOST_STATE.with(|state| {
            assert_eq!(state.borrow().bt_surrenders, 1);
            assert_eq!(state.borrow().fallback_calls, 1);
        });

        let mut direct = Interactive::<DirectFakeHost>::with_receipt_owner(None);
        let devices = direct
            .execute(Request::Devices, &mut || false, &mut |_| {})
            .unwrap();
        assert_eq!(devices["discovery"]["candidates"], json!([]));
        HOST_STATE.with(|state| {
            assert_eq!(state.borrow().fallback_calls, 1);
        });
        assert_eq!(Model::Kk3Max, main_package().info().model);
    }
}
