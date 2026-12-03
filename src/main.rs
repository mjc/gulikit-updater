use clap::{Parser, Subcommand, ValueEnum};
use gulikit_core::{
    identity::{
        CatalogEntry, DeviceCatalog, DeviceIdentification, FlashSupport, IdentificationReport,
        ProductCategory,
    },
    package::{Component, Model, catalog},
};
use gulikit_platform::inspect_package;
use std::{
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    version,
    about = "Inspect and update a user-confirmed KK3 Max NS39 controller"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Enumerate all recognized update candidates. Put only one device in update mode.
    Devices {
        #[arg(long)]
        json: bool,
    },
    /// Read a version in the selected mode: Main APS+A, Bluetooth Gear/Set+A.
    Probe {
        #[arg(long)]
        component: Component,
        #[arg(long, required = true)]
        confirm_ns39: bool,
        #[arg(long)]
        json: bool,
    },
    /// Update one component in its separate mode (Main APS+A; Bluetooth Gear/Set+A).
    Update {
        path: PathBuf,
        /// Permit the reviewed selected release to replace a newer installed version.
        #[arg(long)]
        allow_downgrade: bool,
        /// Permit reflashing the same reviewed firmware version to repair a controller.
        #[arg(long, conflicts_with = "allow_downgrade")]
        allow_reinstall: bool,
        #[arg(long)]
        model: Model,
        #[arg(long)]
        component: Component,
        #[arg(long, required = true)]
        confirm_ns39: bool,
        #[arg(long)]
        record: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// After off/on restart and update-mode re-entry, verify the same physical controller.
    Verify {
        attempt: PathBuf,
        /// New host record linking this fresh readback to the original attempt.
        #[arg(long)]
        record: PathBuf,
        #[arg(long, required = true)]
        confirm_ns39: bool,
        #[arg(long, required = true)]
        confirm_same_controller: bool,
        #[arg(long)]
        json: bool,
    },
    /// List documented products and update-mode entry guidance without accessing devices.
    Catalog {
        /// Filter to one exact catalog product ID (for example, ns39, pc05, or ns35).
        #[arg(long)]
        product: Option<String>,
        /// Filter to one product category.
        #[arg(long, value_enum)]
        category: Option<CatalogCategory>,
        #[arg(long)]
        json: bool,
    },
    /// Optional read-only scan of connected USB devices and update-mode entry steps.
    Identify {
        #[arg(long)]
        json: bool,
    },
    /// List the reviewed firmware releases supported by this build.
    Packages {
        #[arg(long)]
        json: bool,
    },
    /// Show recorded firmware changes between two versions without accessing a controller.
    Changelog {
        #[arg(long, default_value = "kk3-max")]
        model: Model,
        #[arg(long)]
        component: Component,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        json: bool,
    },
    /// Validate a package without accessing a controller.
    Package {
        #[command(subcommand)]
        command: PackageCommand,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CatalogCategory {
    Controller,
    Adapter,
    Dock,
}

impl From<CatalogCategory> for ProductCategory {
    fn from(category: CatalogCategory) -> Self {
        match category {
            CatalogCategory::Controller => Self::Controller,
            CatalogCategory::Adapter => Self::Adapter,
            CatalogCategory::Dock => Self::Dock,
        }
    }
}

#[derive(Subcommand)]
enum PackageCommand {
    /// Validate an original official ZIP and inspect its selected payload.
    Inspect {
        path: PathBuf,
        #[arg(long)]
        model: Model,
        #[arg(long)]
        component: Component,
        #[arg(long)]
        json: bool,
    },
}

fn write_json(writer: impl Write, mut body: serde_json::Value) -> io::Result<()> {
    let mut writer = writer;
    body.as_object_mut()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "JSON output body must be an object",
            )
        })?
        .insert("schema_version".into(), serde_json::json!(1));
    serde_json::to_writer_pretty(&mut writer, &body)?;
    writeln!(writer)
}

fn write_native_result(
    result: Result<serde_json::Value, AppError>,
    json: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> io::Result<ExitCode> {
    match result {
        Ok(value) => {
            let code = outcome_code(&value);
            if json {
                write_json(out, value)?;
            } else {
                serde_json::to_writer_pretty(&mut *out, &value)?;
                writeln!(out)?;
            }
            Ok(ExitCode::from(code))
        }
        Err(error) => {
            if json {
                write_json(
                    err,
                    serde_json::json!({"error":{"kind":error.kind,"message":error.message,"cleanup_errors":error.cleanup_errors}}),
                )?;
            } else {
                writeln!(err, "{}; cleanup={:?}", error.message, error.cleanup_errors)?;
            }
            Ok(ExitCode::from(error.code))
        }
    }
}

fn run(cli: Cli, out: &mut impl Write, err: &mut impl Write) -> io::Result<ExitCode> {
    match cli.command {
        command @ (Command::Devices { .. }
        | Command::Probe { .. }
        | Command::Update { .. }
        | Command::Verify { .. }) => {
            let json = match &command {
                Command::Devices { json }
                | Command::Probe { json, .. }
                | Command::Update { json, .. }
                | Command::Verify { json, .. } => *json,
                _ => unreachable!(),
            };
            write_native_result(native_command(command), json, out, err)
        }
        Command::Catalog {
            product,
            category,
            json,
        } => write_catalog(product.as_deref(), category, json, out, err),
        Command::Identify { json } => run_identify(json, out, err),
        Command::Changelog {
            model,
            component,
            from,
            to,
            json,
        } => changelog_cli::write_comparison(model, component, &from, &to, json, out, err),
        Command::Packages { json } => {
            if json {
                write_json(out, serde_json::json!({"packages": catalog()}))?;
            } else {
                for release in catalog() {
                    writeln!(
                        out,
                        "{} {} {} — {}",
                        release.model, release.component, release.version, release.archive
                    )?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Package {
            command:
                PackageCommand::Inspect {
                    path,
                    model,
                    component,
                    json,
                },
        } => match inspect_package(&path, model, component) {
            Ok(package) => {
                if json {
                    write_json(out, serde_json::json!({"package": package.info()}))?;
                } else {
                    let info = package.info();
                    writeln!(
                        out,
                        "Reviewed package: {} {} {}",
                        info.model, info.component, info.version
                    )?;
                    writeln!(out, "Member: {}", info.member)?;
                    writeln!(
                        out,
                        "Payload: {} bytes\nSHA-256: {}",
                        info.payload_size, info.payload_sha256
                    )?;
                    writeln!(out, "Source: {}", info.source_url)?;
                    writeln!(
                        out,
                        "Package inspection only; installed firmware has not been checked."
                    )?;
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => {
                let error = AppError::from(error);
                if json {
                    write_json(
                        err,
                        serde_json::json!({"error": {"kind": error.kind, "message": error.message}}),
                    )?;
                } else {
                    writeln!(err, "{}", error.message)?;
                }
                Ok(ExitCode::from(error.code))
            }
        },
    }
}

fn write_catalog(
    product: Option<&str>,
    category: Option<CatalogCategory>,
    json: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> io::Result<ExitCode> {
    let catalog = DeviceCatalog::shared();
    let entries: Vec<&CatalogEntry> = if let Some(product_id) = product {
        let Some(entry) = catalog
            .entries()
            .iter()
            .find(|entry| entry.id.eq_ignore_ascii_case(product_id))
        else {
            let message = format!("Unknown catalog product '{product_id}'.");
            if json {
                write_json(
                    err,
                    serde_json::json!({"error": {"kind": "unknown_product", "message": message}}),
                )?;
            } else {
                writeln!(err, "{message}")?;
            }
            return Ok(ExitCode::from(2));
        };
        vec![entry]
    } else {
        catalog.entries().iter().collect()
    };

    let category_filter = category.map(ProductCategory::from);
    let products: Vec<&CatalogEntry> = entries
        .into_iter()
        .filter(|entry| category_filter.is_none_or(|wanted| entry.category == wanted))
        .collect();

    if json {
        write_json(out, serde_json::json!({"products": products}))?;
    } else if products.is_empty() {
        writeln!(out, "No matching catalog products.")?;
    } else {
        for (index, entry) in products.iter().enumerate() {
            if index > 0 {
                writeln!(out)?;
            }
            write_catalog_entry(out, entry)?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn write_catalog_entry(out: &mut impl Write, entry: &CatalogEntry) -> io::Result<()> {
    let support = match entry.flash_support {
        FlashSupport::Supported => "supported",
        FlashSupport::Unsupported => "unsupported (guidance only)",
    };
    writeln!(out, "{} — {}", entry.id, entry.display_name)?;
    if let Some(model_code) = entry.model_code {
        writeln!(
            out,
            "  category: {} | model: {model_code} | flashing: {support}",
            entry.category
        )?;
    } else {
        writeln!(out, "  category: {} | flashing: {support}", entry.category)?;
    }
    for component in entry.components {
        writeln!(
            out,
            "  {}: {}",
            component.component, component.entry_instructions
        )?;
    }
    Ok(())
}

fn run_identify(json: bool, out: &mut impl Write, err: &mut impl Write) -> io::Result<ExitCode> {
    match collect_host_usb_observations() {
        Ok(observations) => {
            let report = gulikit_platform::discovery::identify_gulikit_devices(&observations);
            write_identification_report(&report, json, out)?;
            Ok(ExitCode::SUCCESS)
        }
        Err(message) => {
            if json {
                write_json(
                    err,
                    serde_json::json!({"error": {"kind": "device_refused", "message": message}}),
                )?;
            } else {
                writeln!(err, "{message}")?;
            }
            Ok(ExitCode::from(5))
        }
    }
}

fn collect_host_usb_observations()
-> Result<Vec<gulikit_core::identity::UsbDeviceObservation>, String> {
    #[cfg(target_os = "macos")]
    {
        gulikit_platform::macos::discover_usb_observations()
    }
    #[cfg(target_os = "linux")]
    {
        gulikit_platform::linux_sysfs::discover_usb_observations()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Err(
            "Read-only USB device identification currently supports macOS and Linux; use `gulikit-updater catalog` offline on this OS."
                .into(),
        )
    }
}

fn write_identification_report(
    report: &IdentificationReport,
    json: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    if json {
        return write_json(out, serde_json::json!({"report": report}));
    }
    match report {
        IdentificationReport::NoDevice => {
            writeln!(
                out,
                "No GuliKit device detected. Connect in normal mode to identify, or enter update mode directly."
            )?;
        }
        IdentificationReport::Single(identification) => {
            write_single_identification(out, identification)?;
        }
        IdentificationReport::MultipleDevices(devices) => {
            writeln!(
                out,
                "Multiple GuliKit devices detected ({}). Keep only one connected before updating.",
                devices.len()
            )?;
            for (index, identification) in devices.iter().enumerate() {
                writeln!(out)?;
                writeln!(out, "[Device {}]", index + 1)?;
                write_single_identification(out, identification)?;
            }
        }
    }
    Ok(())
}

fn write_single_identification(
    out: &mut impl Write,
    identification: &DeviceIdentification,
) -> io::Result<()> {
    match identification {
        DeviceIdentification::Exact {
            usb,
            mode,
            product_id,
            ..
        } => {
            let mode_text = mode
                .as_ref()
                .map_or_else(|| "unknown".into(), ToString::to_string);
            writeln!(out, "Identified: {product_id} ({usb}, mode: {mode_text})")?;
            if let Some(entry) = identification.catalog_entry() {
                write_catalog_entry(out, entry)?;
            }
        }
        DeviceIdentification::FamilyAmbiguous {
            usb,
            mode,
            family,
            candidate_ids,
            reason,
            ..
        } => {
            let mode_text = mode
                .as_ref()
                .map_or_else(|| "unknown".into(), ToString::to_string);
            writeln!(
                out,
                "Ambiguous family '{family}' ({usb}, mode: {mode_text}): {reason}"
            )?;
            writeln!(out, "  candidates: {}", candidate_ids.join(", "))?;
        }
        DeviceIdentification::Conflicting {
            usb,
            candidate_ids,
            reason,
            ..
        } => {
            writeln!(out, "Conflicting device identity ({usb}): {reason}")?;
            if !candidate_ids.is_empty() {
                writeln!(out, "  candidates: {}", candidate_ids.join(", "))?;
            }
        }
        DeviceIdentification::Unknown { usb, .. } => {
            writeln!(out, "Unrecognized USB device ({usb}).")?;
        }
    }
    Ok(())
}

use gulikit_updater::updater::ApplicationError as AppError;

fn native_command(command: Command) -> Result<serde_json::Value, AppError> {
    #[cfg(target_os = "macos")]
    if let Command::Update {
        component: Component::Main,
        ..
    } = &command
    {
        return main_supervision::update(command);
    }
    // Package rejection precedes device access and attempt-file creation on every OS.
    let package = if let Command::Update {
        path,
        model,
        component,
        ..
    } = &command
    {
        Some(inspect_package(path, *model, *component)?)
    } else {
        None
    };
    native::execute(command, package)
}
fn outcome_code(value: &serde_json::Value) -> u8 {
    if value.pointer("/transfer/outcome").and_then(|v| v.as_str()) == Some("outcome_unknown") {
        return 9;
    }
    if value.pointer("/transfer/outcome").and_then(|v| v.as_str())
        == Some("destination_created_without_payload")
    {
        return 8;
    }
    if ["/transfer/cleanup_errors", "/cleanup_errors"]
        .iter()
        .any(|path| {
            value
                .pointer(path)
                .and_then(|v| v.as_array())
                .is_some_and(|errors| !errors.is_empty())
        })
    {
        return 8;
    }
    if value
        .pointer("/transfer/error")
        .and_then(|value| value.as_str())
        .is_some()
    {
        return 5;
    }
    match value.pointer("/transfer/outcome").and_then(|v| v.as_str()) {
        Some("already_current" | "installed_verified") | None => 0,
        Some(
            "transfer_completed_awaiting_verification" | "transfer_submitted_pending_completion",
        ) => 7,
        Some("outcome_unknown") => 9,
        _ => 5,
    }
}

mod changelog_cli;
#[cfg(target_os = "macos")]
mod main_supervision;
mod native;

fn main() -> ExitCode {
    #[cfg(target_os = "macos")]
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new(
            gulikit_platform::macos_helper::HELPER_ARGUMENT,
        ))
    {
        if std::env::args_os().count() != 2 {
            eprintln!("The privileged helper accepts no additional arguments.");
            return ExitCode::from(2);
        }
        return match gulikit_platform::macos_helper::serve(std::time::Duration::from_secs(30)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                ExitCode::from(4)
            }
        };
    }
    #[cfg(target_os = "macos")]
    if let Some(code) = std::env::args_os()
        .nth(1)
        .as_deref()
        .and_then(gulikit_updater::supervision::dispatch_internal)
    {
        return ExitCode::from(code);
    }
    let cli = Cli::parse();
    match run(cli, &mut io::stdout().lock(), &mut io::stderr().lock()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("output failed: {error}");
            ExitCode::from(4)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_failure_codes_distinguish_host_io_and_restoration_attention() {
        let io = AppError::host_io("cannot create record".into());
        assert_eq!(io.kind, "host_record_io");
        assert_eq!(io.code, 4);
        let acquisition = gulikit_platform::acquisition::AcquisitionError::after_cleanup(
            "USB open failed".into(),
            Err("remount failed".into()),
        );
        let failure = AppError::from(acquisition);
        assert_eq!(failure.code, 8);
        assert_eq!(failure.message, "USB open failed");
        assert_eq!(failure.cleanup_errors, ["remount failed"]);
    }
    #[test]
    fn cleanup_failure_cannot_have_a_success_exit_status() {
        let value = serde_json::json!({"transfer":{"outcome":"already_current","cleanup_errors":["remount failed"]}});
        assert_eq!(outcome_code(&value), 8);
        let unknown = serde_json::json!({"transfer":{"outcome":"outcome_unknown","cleanup_errors":["remount failed"]}});
        assert_eq!(outcome_code(&unknown), 9);
    }
    #[test]
    fn created_main_file_without_payload_requires_attention() {
        let value = serde_json::json!({"transfer":{"outcome":"destination_created_without_payload","main_destination_created":true,"bytes_submitted":0,"error":"cancelled","cleanup_errors":[]}});
        assert_eq!(outcome_code(&value), 8);
    }
    #[test]
    fn probe_cleanup_failure_preserves_readback_but_requires_attention() {
        let value = serde_json::json!({"installed_version":"5.07","raw_version_bytes":[1,2],"cleanup_errors":["driver restoration pending"]});
        assert_eq!(outcome_code(&value), 8);
    }
    #[test]
    fn verification_read_error_cannot_reuse_a_previous_success_exit_status() {
        let value = serde_json::json!({"transfer":{"outcome":"already_current","error":"fresh read failed","cleanup_errors":[]}});
        assert_eq!(outcome_code(&value), 5);
    }
    #[test]
    fn json_envelope_replaces_existing_schema_marker() {
        let mut out = Vec::new();
        write_json(
            &mut out,
            serde_json::json!({"schema_version":1,"event":"attempt_result"}),
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("\"schema_version\"").count(), 1);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap()["schema_version"],
            1
        );
    }
    #[test]
    fn json_envelope_preserves_nested_evidence_and_rejects_nonobjects() {
        let body = serde_json::json!({
            "schema_version":0,
            "evidence":{"raw":[0,255,13,10], "error":"quoted \"message\"\nUSB — failed", "nullable":null}
        });
        let mut expected = body.clone();
        expected["schema_version"] = 1.into();
        let mut out = Vec::new();
        write_json(&mut out, body).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out).unwrap(),
            expected
        );
        assert_eq!(out.last(), Some(&b'\n'));
        for body in [
            serde_json::json!(null),
            serde_json::json!([1]),
            serde_json::json!("text"),
        ] {
            let mut out = Vec::new();
            let error = write_json(&mut out, body).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(out, [] as [u8; 0]);
        }
    }
    #[test]
    fn identification_report_formats_human_and_json_outcomes() {
        use gulikit_core::{
            identity::{SHARED_RUNTIME_ZHIXU_USB, UsbDeviceObservation, identify_connected},
            profile::UsbId,
        };

        let mut out = Vec::new();
        write_identification_report(&IdentificationReport::NoDevice, false, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("No GuliKit device detected"));

        let mut ns35 = UsbDeviceObservation {
            ancestor: 1,
            generation: 1,
            usb: UsbId::new(0x1f29, 0x87e1),
            manufacturer: Some("GuliKit".into()),
            product_string: Some("GuliKit Switch 2 Dock NS35".into()),
            bcd_device: None,
            storage_vendor: None,
            storage_product: None,
            volume_label: None,
        };
        let exact = identify_connected(std::slice::from_ref(&ns35));
        let mut out = Vec::new();
        write_identification_report(&exact, false, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("ns35"), "{text}");
        assert!(text.contains("unsupported (guidance only)"), "{text}");

        let mut out = Vec::new();
        write_identification_report(&exact, true, &mut out).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(parsed["schema_version"], 1);

        let generic = UsbDeviceObservation {
            ancestor: 2,
            generation: 1,
            usb: SHARED_RUNTIME_ZHIXU_USB,
            manufacturer: Some("ZhiXu".into()),
            product_string: Some("GuliKit Controller A".into()),
            bcd_device: None,
            storage_vendor: None,
            storage_product: None,
            volume_label: None,
        };
        let ambiguous = identify_connected(std::slice::from_ref(&generic));
        let mut out = Vec::new();
        write_identification_report(&ambiguous, false, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Ambiguous family"), "{text}");

        ns35.ancestor = 3;
        let multi = identify_connected(&[ns35, generic]);
        let mut out = Vec::new();
        write_identification_report(&multi, false, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("Multiple GuliKit devices detected (2)"),
            "{text}"
        );
    }
}
