//! Host I/O adapters. Firmware compatibility decisions belong to the core.
#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "macos")]
pub mod macos_helper;
#[cfg(target_os = "windows")]
pub mod windows;

pub mod acquisition;
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows", test))]
mod completion;
pub mod discovery;
pub mod host;
pub mod journal;
pub mod linux_sysfs;
#[cfg(unix)]
pub mod lock;
#[cfg(unix)]
pub mod main_worker;
#[cfg(unix)]
pub mod volume;
pub mod windows_discovery;

use gulikit_core::package::{
    ArchiveSelection, Component, MAX_ARCHIVE_SIZE, Model, PackageError, VerifiedPackage,
};
use std::{fs::File, io::Read, path::Path};

#[derive(Debug, thiserror::Error)]
pub enum InspectError {
    #[error("cannot read package: {0}")]
    Io(#[from] std::io::Error),
    #[error("package input must be a regular file")]
    NotFile,
    #[error(transparent)]
    Rejected(#[from] PackageError),
}

/// Read a bounded local package without opening a controller or running an EXE.
///
/// # Errors
///
/// Returns an error if the input is not a readable regular file, exceeds the archive bound, or fails reviewed package validation.
pub fn inspect_package(
    path: &Path,
    model: Model,
    component: Component,
) -> Result<VerifiedPackage, InspectError> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(InspectError::NotFile);
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(InspectError::NotFile);
    }
    let mut bytes = Vec::new();
    file.take(MAX_ARCHIVE_SIZE as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(VerifiedPackage::inspect(&bytes, model, component)?)
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, InspectError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(InspectError::NotFile);
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Re-read the selected archive before a transfer, checking its immutable snapshot.
///
/// # Errors
/// Rejects non-regular files, unreadable files and any changed archive, member or payload.
pub fn inspect_archive_package(
    path: &Path,
    selection: &ArchiveSelection,
) -> Result<VerifiedPackage, InspectError> {
    let bytes = read_bounded_regular_file(path, selection.data().archive_size)?;
    Ok(VerifiedPackage::inspect_selected(&bytes, selection)?)
}

/// Read a bounded local `.zip` or `.bin` firmware package for any catalog product (untested).
///
/// Uses the same symlink-refusing, non-blocking bounded read path as [`inspect_archive_package`].
///
/// # Errors
/// Rejects non-regular or unreadable files, oversized inputs, non-UTF-8 filenames,
/// encrypted/ambiguous ZIP archives, and opaque Windows `.exe` updaters.
pub fn inspect_untested_local_package(
    path: &Path,
    product_id: &str,
    model_code: Option<&str>,
    component: Component,
) -> Result<VerifiedPackage, InspectError> {
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            InspectError::Rejected(PackageError::LocalPackage(
                "package filename must be valid UTF-8 with a .zip or .bin extension".into(),
            ))
        })?;
    let bytes = read_bounded_regular_file(path, MAX_ARCHIVE_SIZE as u64)?;
    Ok(VerifiedPackage::inspect_untested_local(
        &bytes, filename, product_id, model_code, component,
    )?)
}
