use super::super::{ApplicationError as AppError, Request, check_attachment};
use super::record_path;
use gulikit_core::{
    identity::{ComponentSpec, DeviceCatalog, UpdateTransport},
    ns35::{NS35_BOOTLOADER_VID_PID, Ns35Error},
    package::Component,
    profile::ComponentKind,
    update::{
        BluetoothPort, MainPort, Outcome, TransferRecord, Verification,
        update_bluetooth_with_progress, update_main_untested_with_progress,
        update_main_with_progress, verify_restart,
    },
    version::{BT_SIGNATURE, BluetoothVersion, MainVersion, VersionDecision},
};
use gulikit_platform::journal::{ReceiptOwner, Recorded, finalize_record, write_event};
use gulikit_platform::windows::{
    BluetoothSession, GuliTxtReadError, MainSession, Session, WindowsNs35Candidate,
    WindowsNs35Port, WindowsProcessLock, create_host_record, discover, discover_ns35, read_attempt,
};
use serde_json::{Value, json};
use std::path::Path;

#[derive(Default)]
pub(in crate::updater) struct Interactive {
    inspected: Option<BluetoothSession>,
    receipt_owner: Option<ReceiptOwner>,
}

impl Interactive {
    pub(in crate::updater) fn with_receipt_owner(receipt_owner: Option<ReceiptOwner>) -> Self {
        Self {
            inspected: None,
            receipt_owner,
        }
    }
}

impl Drop for Interactive {
    fn drop(&mut self) {
        if let Some(port) = self.inspected.take() {
            port.surrender();
        }
    }
}

fn prepare_retained_verification<P, T>(
    retained: &mut Option<P>,
    component: Component,
    mut check_session: impl FnMut(&mut P) -> Result<(), String>,
    prepare: impl FnOnce(&mut P) -> Result<T, AppError>,
    surrender: impl FnOnce(P),
) -> Result<Option<(P, T)>, AppError> {
    if component != Component::Bluetooth {
        if let Some(port) = retained.take() {
            surrender(port);
        }
        return Ok(None);
    }

    let Some(port) = retained.as_mut() else {
        return Ok(None);
    };
    if check_session(port).is_err() {
        if let Some(port) = retained.take() {
            surrender(port);
        }
        return Ok(None);
    }

    prepare_retained_port(retained, prepare).map(Some)
}

fn read_verification_receipt(
    attempt: &Path,
    expected: Option<&super::super::ReceiptIdentity>,
) -> Result<super::super::PriorAttempt, AppError> {
    let bytes = read_attempt(attempt).map_err(AppError::host_io)?;
    let prior = super::super::PriorAttempt::parse(&bytes)?;
    prior.require_verifiable()?;
    if let Some(expected) = expected {
        prior.require_identity(expected)?;
    }
    Ok(prior)
}

fn prepare_retained_port<P, T>(
    retained: &mut Option<P>,
    prepare: impl FnOnce(&mut P) -> Result<T, AppError>,
) -> Result<(P, T), AppError> {
    let prepared = prepare(
        retained
            .as_mut()
            .ok_or("Inspect Bluetooth before continuing.")?,
    )?;
    let port = retained
        .take()
        .ok_or("Inspected Bluetooth session is unavailable.")?;
    Ok((port, prepared))
}

fn inspect_retaining_port<P>(
    retained: &mut Option<P>,
    open: impl FnOnce() -> Result<P, AppError>,
    read: impl FnOnce(&mut P) -> Result<Vec<u8>, String>,
    finish: impl FnOnce(&mut P) -> Result<(), String>,
    cancelled: impl FnMut() -> bool,
) -> Result<(&mut P, Vec<u8>), AppError> {
    let port = match retained.take() {
        Some(port) => port,
        None => open()?,
    };
    let (port, raw) = read_for_interactive_inspection(port, read, finish, cancelled)?;
    Ok((retained.insert(port), raw))
}

fn read_for_interactive_inspection<P>(
    mut port: P,
    read: impl FnOnce(&mut P) -> Result<Vec<u8>, String>,
    finish: impl FnOnce(&mut P) -> Result<(), String>,
    mut cancelled: impl FnMut() -> bool,
) -> Result<(P, Vec<u8>), AppError> {
    let raw = read_version(&mut port, read, &mut cancelled);
    match raw {
        Ok(raw) => Ok((port, raw)),
        Err(error) => {
            let errors = finish(&mut port).err().into_iter().collect();
            Err(AppError::from(error).with_cleanup(errors))
        }
    }
}

fn read_with_cleanup<P>(
    port: &mut P,
    read: impl FnOnce(&mut P) -> Result<Vec<u8>, String>,
    finish: impl FnOnce(&mut P) -> Result<(), String>,
    mut cancelled: impl FnMut() -> bool,
) -> (Result<Vec<u8>, String>, Result<(), String>) {
    let result = read_version(port, read, &mut cancelled);
    let cleanup = finish(port);
    (result, cleanup)
}

fn read_version<P>(
    port: &mut P,
    read: impl FnOnce(&mut P) -> Result<Vec<u8>, String>,
    cancelled: &mut impl FnMut() -> bool,
) -> Result<Vec<u8>, String> {
    if cancelled() {
        Err("Cancelled before version read".into())
    } else {
        let result = read(port);
        if cancelled() {
            Err(match result {
                Ok(_) => "Cancelled during version read".into(),
                Err(error) => format!("Cancelled during version read; {error}"),
            })
        } else {
            result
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

fn select_single_ns35(
    candidates: &[WindowsNs35Candidate],
    expected_attachment: Option<super::super::Attachment>,
) -> Result<WindowsNs35Candidate, String> {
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

fn probe_ns35(
    component: Component,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Value, AppError> {
    if cancelled() {
        return Err("Cancelled before NS35 inspection".into());
    }
    let _lock = WindowsProcessLock::acquire()?;
    let candidate = select_single_ns35(&discover_ns35()?, None)?;
    if cancelled() {
        return Err("Cancelled before NS35 inspection".into());
    }
    let target = candidate.to_native_candidate();
    let mut port = WindowsNs35Port::open(&candidate)?;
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
        "identity_provenance": super::super::IDENTITY_PROVENANCE,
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

fn execute_ns35_update(
    package: &gulikit_core::package::VerifiedPackage,
    record: &Path,
    expected_attachment: Option<super::super::Attachment>,
    policy: gulikit_core::version::VersionPolicy,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(gulikit_core::update::Progress),
) -> Result<Value, AppError> {
    if cancelled() {
        return Err("Cancelled before NS35 update".into());
    }
    let _lock = WindowsProcessLock::acquire()?;
    let candidate = select_single_ns35(&discover_ns35()?, expected_attachment)?;
    let target = candidate.to_native_candidate();
    let mut journal = create_host_record(record, &[]).map_err(AppError::host_io)?;
    let mut start = json!({
        "event": "attempt_started",
        "schema_version": 1,
        "version_policy": policy,
        "target": target,
        "package": package.info(),
        "transport": "vendor_usb_control",
        "identity_provenance": super::super::IDENTITY_PROVENANCE,
        "post_restart_association": "pending; generic ASL USB ID with no unique serial",
    });
    if candidate.vendor == NS35_BOOTLOADER_VID_PID.0 {
        start["bootloader_mode"] = json!(true);
    }
    write_event(&mut journal, &start).map_err(AppError::host_io)?;

    let (expected_version, mut port) = match open_ns35_for_update(&candidate, package) {
        Ok(opened) => opened,
        Err(error) => {
            let result = TransferRecord {
                outcome: Outcome::Refused,
                version_policy: policy,
                error: Some(error),
                ..TransferRecord::default()
            };
            return Ok(finish_ns35_attempt(
                &mut journal,
                &target,
                package.info(),
                &result,
            ));
        }
    };

    let total = package.info().payload_size;
    let mut last_bytes = 0usize;
    let mut progress_cb = |written: u32, total_chunks: u32| {
        let bytes = ns35_progress_bytes(written, total_chunks, total);
        last_bytes = bytes;
        progress(gulikit_core::update::Progress {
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

    Ok(finalize_ns35_flash(
        &mut journal,
        &candidate,
        &target,
        package.info(),
        policy,
        last_bytes,
        flash_result,
    ))
}

fn open_ns35_for_update(
    candidate: &WindowsNs35Candidate,
    package: &gulikit_core::package::VerifiedPackage,
) -> Result<(Option<gulikit_core::ns35::Ns35Version>, WindowsNs35Port), String> {
    let app_slice =
        gulikit_core::ns35::extract_app_payload(package.payload()).map_err(|e| e.to_string())?;
    let expected_version = gulikit_core::ns35::extract_release_version(app_slice).ok();
    let port = WindowsNs35Port::open(candidate)?;
    Ok((expected_version, port))
}

fn ns35_uncertain_reply(finalized: &Value, error: &str) -> Value {
    json!({
        "event": "attempt_supervision_result",
        "record_finalized": finalized["record_finalized"],
        "transfer": {"outcome": "outcome_unknown", "error": error},
    })
}

fn classify_ns35_error(
    candidate: &WindowsNs35Candidate,
    error: &Ns35Error,
) -> (Outcome, bool, String) {
    match error {
        Ns35Error::Cancelled => (Outcome::CancelledBeforeWrite, false, error.to_string()),
        Ns35Error::InvalidImageSize { .. }
        | Ns35Error::InvalidTrailerCrc { .. }
        | Ns35Error::VersionReadFailed(_)
        | Ns35Error::ShortVersionResponse { .. }
        | Ns35Error::InitFailed { .. } => (Outcome::Refused, false, error.to_string()),
        Ns35Error::VerifyTimeout { .. } if candidate.vendor == NS35_BOOTLOADER_VID_PID.0 => (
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
fn finalize_ns35_flash(
    journal: &mut std::fs::File,
    candidate: &WindowsNs35Candidate,
    target: &gulikit_platform::discovery::NativeCandidate,
    package: &gulikit_core::package::PackageInfo,
    policy: gulikit_core::version::VersionPolicy,
    last_bytes: usize,
    flash_result: Result<gulikit_core::ns35::Ns35FlashReport, Ns35Error>,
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
                let finalized = finish_ns35_attempt(journal, target, package, &result);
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
            finish_ns35_attempt(journal, target, package, &result)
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
            let finalized = finish_ns35_attempt(journal, target, package, &result);
            if uncertain {
                ns35_uncertain_reply(&finalized, &message)
            } else {
                finalized
            }
        }
    }
}

fn finish_ns35_attempt(
    journal: &mut std::fs::File,
    target: &gulikit_platform::discovery::NativeCandidate,
    package: &gulikit_core::package::PackageInfo,
    result: &TransferRecord,
) -> Value {
    let action = super::super::operator_action(package.component, result.outcome);
    let record = json!({
        "event": "attempt_result",
        "schema_version": 1,
        "transport": "vendor_usb_control",
        "target": target,
        "package": package,
        "transfer": result,
        "operator_action": action,
    });
    finalize_record(journal, record)
}

fn verify_ns35_attempt(
    request: VerifyAttempt<'_>,
    prior: &super::super::PriorAttempt,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<Value, AppError> {
    if cancelled() {
        return Err("Cancelled before NS35 verification".into());
    }
    let _lock = WindowsProcessLock::acquire()?;
    let candidate = select_single_ns35(&discover_ns35()?, None)?;
    let target = candidate.to_native_candidate();
    let mut journal = create_host_record(request.record, &[]).map_err(AppError::host_io)?;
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
        WindowsNs35Port::open(&candidate).and_then(|mut port| {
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
        "same_unit_association": super::super::same_unit_association(request.confirm_same_controller),
        "transfer": {"outcome": outcome, "error": error, "cleanup_errors": []},
    });
    Ok(finalize_record(&mut journal, record))
}

fn observed_volume_label(target: &gulikit_platform::discovery::NativeCandidate) -> Option<&str> {
    let mount = target.mount.as_ref()?;
    target
        .disks
        .iter()
        .find(|disk| disk.mount == *mount)
        .and_then(|disk| disk.volume_label.as_deref())
}

fn enforce_mass_storage_spec(
    spec: Option<&ComponentSpec>,
    target: &gulikit_platform::discovery::NativeCandidate,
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

impl Interactive {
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
            || Ok(Session::open(confirm_ns39, Component::Bluetooth)?.bluetooth()?),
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
            "identity_provenance": super::super::IDENTITY_PROVENANCE,
        }))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Forwards the unpacked Bluetooth Request::Update fields with callbacks."
    )]
    fn update_bluetooth(
        &mut self,
        package: &gulikit_core::package::VerifiedPackage,
        record: &Path,
        expected_attachment: Option<super::super::Attachment>,
        policy: gulikit_core::version::VersionPolicy,
        product_id: Option<&str>,
        cancelled: &mut dyn FnMut() -> bool,
        progress: &mut dyn FnMut(gulikit_core::update::Progress),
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
        Ok(finish_attempt(
            &mut journal,
            &target,
            package.info(),
            &result,
            false,
        ))
    }

    pub(in crate::updater) fn execute(
        &mut self,
        request: Request,
        cancelled: &mut dyn FnMut() -> bool,
        progress: &mut dyn FnMut(gulikit_core::update::Progress),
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
            } => verify_attempt(
                VerifyAttempt {
                    attempt: &attempt,
                    record: &record,
                    confirm_ns39,
                    confirm_same_controller,
                    expected_receipt: expected_receipt.as_ref(),
                },
                cancelled,
                &mut self.inspected,
            ),
            request => {
                self.inspected = None;
                execute(request, None, self.receipt_owner, cancelled, progress)
            }
        }
    }
}

fn start_attempt(
    journal: &mut std::fs::File,
    target: &gulikit_platform::discovery::NativeCandidate,
    package: &gulikit_core::package::PackageInfo,
    policy: gulikit_core::version::VersionPolicy,
    mass_storage_override: bool,
) -> Result<(), AppError> {
    let mut event = json!({
        "event": "attempt_started",
        "schema_version": 1,
        "version_policy": policy,
        "target": target,
        "package": package,
        "identity_provenance": super::super::IDENTITY_PROVENANCE,
        "post_restart_association": "pending; no USB serial is available",
    });
    if mass_storage_override {
        event["transport"] = json!("mass_storage");
    }
    write_event(journal, &event).map_err(AppError::host_io)
}

fn finish_attempt(
    journal: &mut std::fs::File,
    target: &gulikit_platform::discovery::NativeCandidate,
    package: &gulikit_core::package::PackageInfo,
    result: &TransferRecord,
    mass_storage_override: bool,
) -> Value {
    let action = super::super::operator_action(package.component, result.outcome);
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
    finalize_record(journal, record)
}

pub(in crate::updater) fn execute(
    request: Request,
    main_lease: Option<WindowsProcessLock>,
    _receipt_owner: Option<ReceiptOwner>,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(gulikit_core::update::Progress),
) -> Result<Value, AppError> {
    match request {
        Request::Devices => Ok(json!({
            "discovery": discover()?,
            "coverage": "Observed GuliKit update profiles and correlated GuliKit volumes. Put only one device in update mode; future unknown identities may not be recognized.",
        })),
        Request::Probe {
            component,
            confirm_ns39,
            allow_missing_version_file,
            mass_storage_override,
            product_id,
        } => probe(
            component,
            confirm_ns39,
            allow_missing_version_file,
            mass_storage_override,
            product_id.as_deref(),
            cancelled,
        ),
        update @ Request::Update { .. } => execute_update(update, main_lease, cancelled, progress),
        Request::Verify {
            attempt,
            record,
            confirm_ns39,
            confirm_same_controller,
            expected_receipt,
        } => verify_attempt(
            VerifyAttempt {
                attempt: &attempt,
                record: &record,
                confirm_ns39,
                confirm_same_controller,
                expected_receipt: expected_receipt.as_ref(),
            },
            cancelled,
            &mut None,
        ),
    }
}

fn execute_update(
    request: Request,
    mut main_lease: Option<WindowsProcessLock>,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(gulikit_core::update::Progress),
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
        return execute_ns35_update(
            &package,
            &record,
            expected_attachment,
            policy,
            cancelled,
            progress,
        );
    }
    let transport_component = if mass_storage_override {
        Component::Main
    } else {
        component
    };
    let mut session = if let Some(lease) = main_lease.take() {
        Session::open_with_lock(confirm_ns39, transport_component, lease)?
    } else {
        Session::open(confirm_ns39, transport_component)?
    };
    let target = session.target.clone();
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
    let result = transfer_package(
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
    Ok(finish_attempt(
        &mut journal,
        &target,
        package.info(),
        &result,
        mass_storage_override,
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal dispatch carries explicit transport/untested flags alongside the journal and callbacks."
)]
fn transfer_package(
    session: Session,
    package: &gulikit_core::package::VerifiedPackage,
    policy: gulikit_core::version::VersionPolicy,
    allow_missing_version_file: bool,
    mass_storage_override: bool,
    spec: Option<&ComponentSpec>,
    journal: &mut std::fs::File,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(gulikit_core::update::Progress),
) -> TransferRecord {
    let transport_component = if mass_storage_override {
        Component::Main
    } else {
        package.info().component
    };
    match transport_component {
        Component::Main => {
            if let Err(error) = enforce_mass_storage_spec(spec, &session.target) {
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

fn read_untested_main_version(
    port: &mut MainSession,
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
    gulikit_platform::discovery::NativeCandidate,
    Vec<u8>,
    String,
    VersionDecision,
    Option<u8>,
    Vec<String>,
);

fn probe_main(
    confirm_ns39: bool,
    allow_missing_version_file: bool,
    spec: Option<&ComponentSpec>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ProbeOutcome, AppError> {
    let session = Session::open(confirm_ns39, Component::Main)?;
    enforce_mass_storage_spec(spec, &session.target)?;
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

fn probe_bluetooth(
    confirm_ns39: bool,
    spec: Option<&ComponentSpec>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<ProbeOutcome, AppError> {
    let port = Session::open(confirm_ns39, Component::Bluetooth)?.bluetooth()?;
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

fn probe(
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
        return probe_ns35(component, cancelled);
    }
    let transport_component = if mass_storage_override {
        Component::Main
    } else {
        component
    };
    let (target, raw, version, decision, qualified_lun, cleanup_errors) = match transport_component
    {
        Component::Main => probe_main(confirm_ns39, allow_missing_version_file, spec, cancelled)?,
        Component::Bluetooth => probe_bluetooth(confirm_ns39, spec, cancelled)?,
    };
    Ok(json!({
        "component": component,
        "installed_version": version,
        "decision": decision,
        "raw_version_bytes": raw,
        "qualified_bot_lun": qualified_lun,
        "cleanup_errors": cleanup_errors,
        "target": target,
        "identity_provenance": super::super::IDENTITY_PROVENANCE,
    }))
}

#[derive(Clone, Copy)]
struct VerifyAttempt<'a> {
    attempt: &'a Path,
    record: &'a Path,
    confirm_ns39: bool,
    confirm_same_controller: bool,
    expected_receipt: Option<&'a super::super::ReceiptIdentity>,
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

fn verify_attempt(
    request: VerifyAttempt<'_>,
    cancelled: &mut dyn FnMut() -> bool,
    retained: &mut Option<BluetoothSession>,
) -> Result<Value, AppError> {
    let prior_attempt = read_verification_receipt(request.attempt, request.expected_receipt)?;
    let spec = resolve_component_spec(
        prior_attempt.record["package"]["product_id"].as_str(),
        prior_attempt.component,
    )?;
    if is_ns35_spec(spec) {
        if let Some(port) = retained.take() {
            port.surrender();
        }
        return verify_ns35_attempt(request, &prior_attempt, cancelled);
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
    let (target, mut journal, readback) = open_verification_session(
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
        "same_unit_association": super::super::same_unit_association(request.confirm_same_controller),
        "transfer": {"outcome": outcome, "error": error, "cleanup_errors": cleanup_errors},
    });
    Ok(finalize_record(&mut journal, record))
}

fn open_verification_session(
    request: VerifyAttempt<'_>,
    prior: &Value,
    transport_component: Component,
    allow_missing_version_file: bool,
    spec: Option<&ComponentSpec>,
    retained: &mut Option<BluetoothSession>,
    cancelled: &mut dyn FnMut() -> bool,
) -> Result<
    (
        gulikit_platform::discovery::NativeCandidate,
        std::fs::File,
        VersionReadback,
    ),
    AppError,
> {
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
        BluetoothSession::surrender,
    )?;
    if let Some((port, (target, journal))) = retained {
        return Ok((target, journal, read_bluetooth_version(port, cancelled)));
    }
    let mut session = Session::open(
        request.confirm_ns39 || allow_missing_version_file,
        transport_component,
    )?;
    if transport_component == Component::Main {
        enforce_mass_storage_spec(spec, &session.target)?;
    }
    let target = session.target.clone();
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
    let readback = read_verification_version(
        session,
        transport_component,
        allow_missing_version_file,
        cancelled,
    );
    Ok((target, journal, readback))
}

fn start_verification(
    journal: &mut std::fs::File,
    attempt: &Path,
    prior: &Value,
    target: &gulikit_platform::discovery::NativeCandidate,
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
            "same_unit_association": super::super::same_unit_association(same_controller),
        }),
    )
    .map_err(AppError::host_io)
}

struct VersionReadback {
    raw: Result<Vec<u8>, String>,
    cleanup: Result<(), String>,
    qualified_lun: Option<u8>,
}

fn read_verification_version(
    session: Session,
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

fn read_bluetooth_version(
    mut port: BluetoothSession,
    cancelled: &mut dyn FnMut() -> bool,
) -> VersionReadback {
    let qualified_lun = port.qualified_lun();
    let (raw, cleanup) = read_with_cleanup(
        &mut port,
        BluetoothSession::read_info,
        BluetoothPort::finish,
        cancelled,
    );
    VersionReadback {
        raw,
        cleanup,
        qualified_lun,
    }
}
