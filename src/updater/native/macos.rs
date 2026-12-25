use super::super::{ApplicationError as AppError, Request, check_attachment};
use super::{
    inspect_retaining_port, prepare_retained_port, prepare_retained_verification,
    read_verification_receipt, read_with_cleanup, record_path,
};
use gulikit_core::{
    identity::{ComponentSpec, DeviceCatalog, UpdateTransport},
    package::Component,
    profile::ComponentKind,
    update::{
        BluetoothPort, MainPort, TransferRecord, Verification, update_bluetooth_with_progress,
        update_main_untested_with_progress, update_main_with_progress, verify_restart,
    },
    version::{MainVersion, VersionDecision, bluetooth_info},
};
use gulikit_platform::journal::{
    ReceiptOwner, Recorded, finalize_record, finalize_record_for_owner, write_event,
};
use gulikit_platform::macos::{GuliTxtReadError, Session, discover};
use serde_json::Value;
use serde_json::json;

#[derive(Default)]
pub(in crate::updater) struct Interactive {
    inspected: Option<gulikit_platform::macos::BluetoothSession>,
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
        UpdateTransport::VendorUsbControl => Err(format!(
            "{} uses USB EP0 control transfers (343C:0000 / 1F29:0000), not a mass-storage drive or Bluetooth SCSI updater",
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
        UpdateTransport::MassStorageVolume | UpdateTransport::VendorScsiBot => Ok(()),
    }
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
            } => {
                if let Some(spec) =
                    resolve_component_spec(product_id.as_deref(), Component::Bluetooth)?
                {
                    enforce_transport(spec, Component::Bluetooth, false)?;
                }
                let (port, raw) = inspect_retaining_port(
                    &mut self.inspected,
                    || Ok(Session::open(confirm_ns39, Component::Bluetooth)?.bluetooth()?),
                    |port| {
                        let raw = port.read_info()?;
                        bluetooth_info(&raw).map_err(|error| error.to_string())?;
                        Ok(raw)
                    },
                    BluetoothPort::finish,
                    cancelled,
                )?;
                let version = bluetooth_info(&raw).map_err(|error| error.to_string())?;
                let value = json!({"component":Component::Bluetooth,"installed_version":version.to_string(),"decision":version.decision(),"raw_version_bytes":raw,"qualified_bot_lun":port.qualified_lun(),"cleanup_errors":[],"target":port.target(),"identity_provenance":super::super::IDENTITY_PROVENANCE});
                Ok(value)
            }
            Request::Update {
                package,
                confirm_ns39: _,
                record,
                expected_attachment,
                policy,
                mass_storage_override: false,
                product_id,
                ..
            } if package.info().component == Component::Bluetooth => {
                if let Some(spec) =
                    resolve_component_spec(product_id.as_deref(), Component::Bluetooth)?
                {
                    enforce_transport(spec, Component::Bluetooth, false)?;
                    spec.check_firmware_filename(&package.info().member)?;
                }
                let (port, (target, mut journal)) =
                    prepare_retained_port(&mut self.inspected, |port| {
                        let target = port.target().clone();
                        check_attachment(expected_attachment, &target)?;
                        port.check_session()?;
                        let mut journal = port.create_record(&record).map_err(AppError::host_io)?;
                        start_attempt(&mut journal, &target, package.info(), policy, false)?;
                        Ok((target, journal))
                    })?;
                let result = update_bluetooth_with_progress(
                    &mut Recorded::new(port, &mut journal),
                    &package,
                    policy,
                    cancelled,
                    progress,
                );
                Ok(finish_attempt(
                    &mut journal,
                    &target,
                    package.info(),
                    &result,
                    self.receipt_owner,
                    false,
                ))
            }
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
                self.receipt_owner,
            ),
            request => {
                self.inspected = None;
                super::super::execute_frontend(request, self.receipt_owner, cancelled, progress)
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
    let mut event = json!({"event":"attempt_started","schema_version":1,"version_policy":policy,"target":target,"package":package,"identity_provenance":super::super::IDENTITY_PROVENANCE,"post_restart_association":"pending; no USB serial is available"});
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
    receipt_owner: Option<ReceiptOwner>,
    mass_storage_override: bool,
) -> Value {
    let action = super::super::operator_action(package.component, result.outcome);
    let mut record = json!({"event":"attempt_result","schema_version":1,"target":target,"package":package,"transfer":result,"operator_action":action});
    if mass_storage_override {
        record["transport"] = json!("mass_storage");
    }
    match receipt_owner {
        Some(owner) => finalize_record_for_owner(journal, record, owner),
        None => finalize_record(journal, record),
    }
}

pub(in crate::updater) fn execute(
    request: Request,
    mut main_lease: Option<gulikit_platform::lock::ProcessLock>,
    receipt_owner: Option<ReceiptOwner>,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(gulikit_core::update::Progress),
) -> Result<Value, AppError> {
    match request {
        Request::Devices => Ok(
            json!({"discovery":discover()?,"coverage":"Observed GuliKit update profiles and correlated GuliKit volumes. Put only one device in update mode; future unknown identities may not be recognized."}),
        ),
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
        Request::Update {
            package,
            confirm_ns39,
            record,
            expected_attachment,
            policy,
            allow_missing_version_file,
            mass_storage_override,
            product_id,
            ..
        } => {
            let component = package.info().component;
            let spec = resolve_component_spec(product_id.as_deref(), component)?;
            if let Some(spec) = spec {
                enforce_transport(spec, component, mass_storage_override)?;
                spec.check_firmware_filename(&package.info().member)?;
            }
            let transport_component = if mass_storage_override {
                Component::Main
            } else {
                component
            };
            if transport_component == Component::Main && main_lease.is_none() {
                return Err("Main update requires the supervised filesystem worker".into());
            }
            let mut session = if let Some(lease) = main_lease.take() {
                Session::open_main_worker(confirm_ns39, lease)?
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
                receipt_owner,
                mass_storage_override,
            ))
        }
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
            receipt_owner,
        ),
    }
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
    port: &mut gulikit_platform::macos::MainSession,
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

fn probe(
    component: gulikit_core::package::Component,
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
    let transport_component = if mass_storage_override {
        Component::Main
    } else {
        component
    };
    let (target, raw, version, decision, qualified_lun, cleanup_errors) = match transport_component
    {
        Component::Main => {
            let session = Session::open(confirm_ns39, Component::Main)?;
            enforce_mass_storage_spec(spec, &session.target)?;
            let mut port = session.main()?.with_untested(allow_missing_version_file);
            let target = port.target().clone();
            if allow_missing_version_file {
                let (raw, version, decision, cleanup_errors) =
                    read_untested_main_version(&mut port, spec, cancelled)?;
                (target, raw, version, decision, None, cleanup_errors)
            } else {
                let (raw, cleanup) = read_with_cleanup(
                    &mut port,
                    MainPort::read_version,
                    MainPort::finish,
                    &mut *cancelled,
                );
                let cleanup_errors: Vec<_> = cleanup.err().into_iter().collect();
                let raw = raw
                    .map_err(|error| AppError::from(error).with_cleanup(cleanup_errors.clone()))?;
                let version = MainVersion::parse(&raw).map_err(|error| {
                    AppError::from(error.to_string()).with_cleanup(cleanup_errors.clone())
                })?;
                (
                    target,
                    raw,
                    version.to_string(),
                    version.decision(),
                    None,
                    cleanup_errors,
                )
            }
        }
        Component::Bluetooth => {
            let port = Session::open(confirm_ns39, Component::Bluetooth)?.bluetooth()?;
            let target = port.target().clone();
            let VersionReadback {
                raw,
                cleanup,
                qualified_lun,
            } = read_bluetooth_version(port, cancelled);
            let cleanup_errors: Vec<_> = cleanup.err().into_iter().collect();
            let raw =
                raw.map_err(|error| AppError::from(error).with_cleanup(cleanup_errors.clone()))?;
            let version = bluetooth_info(&raw).map_err(|error| {
                AppError::from(format!("{error}; raw={raw:02x?}"))
                    .with_cleanup(cleanup_errors.clone())
            })?;
            (
                target,
                raw,
                version.to_string(),
                version.decision(),
                qualified_lun,
                cleanup_errors,
            )
        }
    };
    Ok(
        json!({"component":component,"installed_version":version,"decision":decision,"raw_version_bytes":raw,"qualified_bot_lun":qualified_lun,"cleanup_errors":cleanup_errors,"target":target,"identity_provenance":super::super::IDENTITY_PROVENANCE}),
    )
}

#[derive(Clone, Copy)]
struct VerifyAttempt<'a> {
    attempt: &'a std::path::Path,
    record: &'a std::path::Path,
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
                Component::Bluetooth => bluetooth_info(&raw)
                    .map(|version| version.to_string())
                    .map_err(|error| error.to_string()),
            };
            (version, Some(raw))
        }
        Err(error) => (Err(error), None),
    }
}

fn verify_attempt(
    request: VerifyAttempt<'_>,
    cancelled: &mut dyn FnMut() -> bool,
    retained: &mut Option<gulikit_platform::macos::BluetoothSession>,
    receipt_owner: Option<ReceiptOwner>,
) -> Result<Value, AppError> {
    let prior = read_verification_receipt(request.attempt, request.expected_receipt)?;
    let (component, expected_version, previous, generation) = (
        prior.component,
        prior.expected_version,
        prior.outcome,
        prior.generation,
    );
    let prior = prior.record;
    let spec = resolve_component_spec(prior["package"]["product_id"].as_str(), component)?;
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
        "event":"verification_result", "schema_version":1,
        "source_attempt":record_path(request.attempt), "verification":observation,
        "raw_version_bytes":raw_version_bytes, "qualified_bot_lun":readback.qualified_lun, "target":target,
        "same_unit_association":super::super::same_unit_association(request.confirm_same_controller),
        "transfer":{"outcome":outcome,"error":error,"cleanup_errors":cleanup_errors}
    });
    Ok(match receipt_owner {
        Some(owner) => finalize_record_for_owner(&mut journal, record, owner),
        None => finalize_record(&mut journal, record),
    })
}

fn open_verification_session(
    request: VerifyAttempt<'_>,
    prior: &Value,
    transport_component: Component,
    allow_missing_version_file: bool,
    spec: Option<&ComponentSpec>,
    retained: &mut Option<gulikit_platform::macos::BluetoothSession>,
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
        gulikit_platform::macos::BluetoothSession::surrender,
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
    attempt: &std::path::Path,
    prior: &Value,
    target: &gulikit_platform::discovery::NativeCandidate,
    same_controller: bool,
) -> Result<(), AppError> {
    write_event(
        journal,
        &json!({
            "event": "verification_started", "schema_version": 1,
            "source_attempt": record_path(attempt), "prior_result": prior, "target": target,
            "same_unit_association": super::super::same_unit_association(same_controller)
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
    mut port: gulikit_platform::macos::BluetoothSession,
    cancelled: &mut dyn FnMut() -> bool,
) -> VersionReadback {
    let qualified_lun = port.qualified_lun();
    let (raw, cleanup) = read_with_cleanup(
        &mut port,
        gulikit_platform::macos::BluetoothSession::read_info,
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
    use gulikit_platform::discovery::{Disk, NativeCandidate};
    use std::path::PathBuf;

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

    #[test]
    fn transport_and_volume_label_rules_are_enforced_from_component_spec() {
        let ns35 = resolve_component_spec(Some("ns35"), Component::Main)
            .unwrap()
            .unwrap();
        let err = enforce_transport(ns35, Component::Main, false).unwrap_err();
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
}
