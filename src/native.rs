//! CLI argument and interruption adapter for the shared application operations.
use super::{AppError, Command, ResolvedProduct};
use gulikit_core::{package::VerifiedPackage, version::VersionPolicy};
use gulikit_updater::updater::{self, Request};
use serde_json::Value;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

fn request(
    command: Command,
    package: Option<VerifiedPackage>,
    resolved: Option<&ResolvedProduct>,
) -> Result<Request, AppError> {
    match command {
        Command::Devices { .. } => Ok(Request::Devices),
        Command::Probe {
            component,
            confirm_ns39,
            confirm_untested,
            ..
        } => {
            let (allow_missing_version_file, mass_storage_override, product_id, confirmed) =
                match resolved {
                    Some(resolved) => (
                        resolved.allow_missing_version_file,
                        resolved.mass_storage_override,
                        Some(resolved.entry.id.to_owned()),
                        if resolved.hardware_verified {
                            confirm_ns39
                        } else {
                            confirm_untested
                        },
                    ),
                    None => (false, false, None, confirm_ns39),
                };
            Ok(Request::Probe {
                component,
                confirm_ns39: confirmed,
                allow_missing_version_file,
                mass_storage_override,
                product_id,
            })
        }
        Command::Update {
            path,
            allow_downgrade,
            allow_reinstall,
            confirm_ns39,
            confirm_untested,
            record,
            ..
        } => {
            let (
                allow_missing_version_file,
                mass_storage_override,
                product_id,
                product_model_code,
                confirmed,
            ) = match resolved {
                Some(resolved) => (
                    resolved.allow_missing_version_file,
                    resolved.mass_storage_override,
                    Some(resolved.entry.id.to_owned()),
                    resolved.entry.model_code.map(str::to_owned),
                    if resolved.hardware_verified {
                        confirm_ns39
                    } else {
                        confirm_untested
                    },
                ),
                None => (false, false, None, None, confirm_ns39),
            };
            Ok(Request::Update {
                archive: path,
                package: package.ok_or("Missing verified package")?,
                confirm_ns39: confirmed,
                record,
                expected_attachment: None,
                policy: if allow_downgrade {
                    VersionPolicy::AllowDowngrade
                } else if allow_reinstall {
                    VersionPolicy::AllowReinstall
                } else {
                    VersionPolicy::UpgradeOnly
                },
                allow_missing_version_file,
                mass_storage_override,
                product_id,
                product_model_code,
            })
        }
        Command::Verify {
            attempt,
            record,
            confirm_ns39,
            confirm_untested,
            confirm_same_controller,
            ..
        } => Ok(Request::Verify {
            attempt,
            record,
            confirm_ns39: confirm_ns39 || confirm_untested,
            confirm_same_controller,
            expected_receipt: None,
        }),
        _ => Err("Not a native command".into()),
    }
}
#[cfg(target_os = "macos")]
fn cancellation(request: &Request) -> Result<Arc<AtomicBool>, AppError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    if let Request::Devices = request {
        return Ok(cancelled);
    }
    let flag = Arc::clone(&cancelled);
    ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst))
        .map_err(|error| error.to_string())?;
    Ok(cancelled)
}
pub fn execute(
    command: Command,
    package: Option<VerifiedPackage>,
    resolved: Option<&ResolvedProduct>,
) -> Result<Value, AppError> {
    let request = request(command, package, resolved)?;
    #[cfg(target_os = "macos")]
    let cancelled = cancellation(&request)?;
    #[cfg(not(target_os = "macos"))]
    let cancelled = Arc::new(AtomicBool::new(false));
    updater::execute_raw(
        request,
        &mut || cancelled.load(Ordering::SeqCst),
        &mut |_| {},
    )
}
