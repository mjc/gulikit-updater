// Slint’s generated bindings contain their own unsafe FFI; application code may not.
#![deny(unsafe_code)]
#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]
use gulikit_ui::{
    backend::{NativeDevice, Worker},
    demo::DemoDevice,
};
use slint::ComponentHandle;
slint::include_modules!();

fn main() -> Result<(), slint::PlatformError> {
    #[cfg(target_os = "macos")]
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    #[cfg(target_os = "macos")]
    if let Some(code) = arguments
        .first()
        .map(std::ffi::OsString::as_os_str)
        .and_then(gulikit_updater::supervision::dispatch_internal)
    {
        std::process::exit(i32::from(code));
    }

    #[cfg(target_os = "macos")]
    let mut args = arguments.into_iter();
    #[cfg(not(target_os = "macos"))]
    let mut args = std::env::args_os().skip(1);
    let argument = args.next();
    let extra = args.next().is_some();
    if !extra
        && argument
            .as_ref()
            .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        println!(
            "GuliKit updater\n\nUsage: gulikit-ui [--demo]\n\nNormal mode uses the native updater. --demo uses a simulated device."
        );
        return Ok(());
    }
    let demo = !extra && argument.as_ref().is_some_and(|arg| arg == "--demo");
    if argument.is_some() && !demo {
        return Err(slint::PlatformError::Other(
            "Usage: gulikit-ui [--demo]".into(),
        ));
    }

    #[cfg(target_os = "macos")]
    initialize_desktop_backend()?;
    let (worker, events) = if demo {
        Worker::spawn(DemoDevice::default())
    } else {
        Worker::spawn_with(NativeDevice::default)
    };
    let (ui, timer) = live_ui::create_mode(
        worker.requests.clone(),
        events,
        worker.cancelled.clone(),
        demo,
    )?;
    let result = ui.run();
    drop(timer);
    drop(ui);
    drop(worker);
    result
}

#[cfg(target_os = "macos")]
fn initialize_desktop_backend() -> Result<(), slint::PlatformError> {
    use slint::winit_030::winit::{
        event_loop::EventLoop,
        platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS},
    };
    let mut builder = EventLoop::with_user_event();
    builder.with_activation_policy(ActivationPolicy::Regular);
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .with_winit_event_loop_builder(builder)
        .select()
}

mod changelog_ui;
mod live_ui;
#[cfg(test)]
mod preview_tests;
#[cfg(test)]
mod ui_tests;
mod workspace_ui;
