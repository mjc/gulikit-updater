//! Background read-only USB identification. Enumerates host USB metadata only; it
//! never opens, captures or writes to a device.
use crate::products::ScanOutcome;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread::JoinHandle,
    time::Duration,
};

/// Source of USB identification results.
pub trait UsbSource {
    /// Whether attached devices may have changed since the previous scan.
    fn may_have_changed(&mut self) -> bool;
    fn scan(&mut self) -> ScanOutcome;
}

/// Scans on request and whenever the source reports a change.
pub struct UsbScanner {
    requests: Option<Sender<()>>,
    results: Receiver<ScanOutcome>,
    paused: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl UsbScanner {
    /// Start scanning on a dedicated thread. The source is built there because
    /// native watchers are bound to the thread that owns them.
    pub fn spawn<S: UsbSource>(
        source: impl FnOnce() -> S + Send + 'static,
        interval: Duration,
    ) -> Self {
        let (requests, wake) = mpsc::channel();
        let (sender, results) = mpsc::channel();
        let paused = Arc::new(AtomicBool::new(false));
        let thread_paused = paused.clone();
        let handle = std::thread::Builder::new()
            .name("gulikit-usb-identify".into())
            .spawn(move || run(&mut source(), &wake, &sender, &thread_paused, interval))
            .ok();
        Self {
            requests: handle.as_ref().map(|_| requests),
            results,
            paused,
            handle,
        }
    }

    /// Scanner for this host's USB devices.
    #[must_use]
    pub fn native() -> Self {
        Self::spawn(NativeUsb::open, Duration::from_secs(1))
    }

    /// Present supplied results without a scanning thread.
    #[must_use]
    pub fn from_results(results: Receiver<ScanOutcome>) -> Self {
        Self {
            requests: None,
            results,
            paused: Arc::default(),
            handle: None,
        }
    }

    /// Ask for a fresh scan. Returns `false` when no scanner is running.
    #[must_use]
    pub fn request(&self) -> bool {
        self.requests
            .as_ref()
            .is_some_and(|requests| requests.send(()).is_ok())
    }

    #[must_use]
    pub const fn can_request(&self) -> bool {
        self.requests.is_some()
    }

    /// Hold scanning while the updater is using a device.
    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    /// Newest result since the previous call.
    #[must_use]
    pub fn latest(&self) -> Option<ScanOutcome> {
        self.results.try_iter().last()
    }
}

impl Drop for UsbScanner {
    fn drop(&mut self) {
        // Closing the request channel ends the scan loop.
        drop(self.requests.take());
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn run(
    source: &mut impl UsbSource,
    wake: &Receiver<()>,
    results: &Sender<ScanOutcome>,
    paused: &AtomicBool,
    interval: Duration,
) {
    let mut last = None;
    let mut requested = true;
    loop {
        if !paused.load(Ordering::Acquire) && (source.may_have_changed() || requested) {
            let outcome = source.scan();
            // A requested scan always answers, so the caller can clear its busy state.
            if requested || last.as_ref() != Some(&outcome) {
                if results.send(outcome.clone()).is_err() {
                    return;
                }
                last = Some(outcome);
            }
            requested = false;
        }
        match wake.recv_timeout(interval) {
            Ok(()) => requested = true,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

struct NativeUsb {
    #[cfg(target_os = "macos")]
    watch: Option<gulikit_platform::macos::TopologyWatch>,
    #[cfg(target_os = "macos")]
    epoch: Option<u64>,
    /// Extra scans after a change, because volumes mount after the USB device appears.
    #[cfg(target_os = "macos")]
    settling: u8,
}

#[cfg(target_os = "macos")]
impl NativeUsb {
    const SETTLE_SCANS: u8 = 4;

    fn open() -> Self {
        Self {
            watch: gulikit_platform::macos::TopologyWatch::open().ok(),
            epoch: None,
            settling: 0,
        }
    }
}

#[cfg(target_os = "macos")]
impl UsbSource for NativeUsb {
    fn may_have_changed(&mut self) -> bool {
        let Some(watch) = &self.watch else {
            return true;
        };
        let epoch = Some(watch.epoch());
        if self.epoch != epoch {
            self.epoch = epoch;
            self.settling = Self::SETTLE_SCANS;
            return true;
        }
        let settling = self.settling > 0;
        self.settling = self.settling.saturating_sub(1);
        settling
    }

    fn scan(&mut self) -> ScanOutcome {
        identify(gulikit_platform::macos::discover_usb_observations())
    }
}

#[cfg(not(target_os = "macos"))]
impl NativeUsb {
    const fn open() -> Self {
        Self {}
    }
}

#[cfg(target_os = "linux")]
impl UsbSource for NativeUsb {
    fn may_have_changed(&mut self) -> bool {
        true
    }

    fn scan(&mut self) -> ScanOutcome {
        identify(gulikit_platform::linux_sysfs::discover_usb_observations())
    }
}

#[cfg(target_os = "windows")]
impl UsbSource for NativeUsb {
    fn may_have_changed(&mut self) -> bool {
        true
    }

    fn scan(&mut self) -> ScanOutcome {
        identify(gulikit_platform::windows::discover_usb_observations())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
impl UsbSource for NativeUsb {
    fn may_have_changed(&mut self) -> bool {
        false
    }

    fn scan(&mut self) -> ScanOutcome {
        ScanOutcome::Unavailable(
            "USB identification is unavailable on this OS. Choose a product below.".into(),
        )
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn identify(
    observations: Result<Vec<gulikit_core::identity::UsbDeviceObservation>, String>,
) -> ScanOutcome {
    match observations {
        Ok(observations) => ScanOutcome::Report(
            gulikit_platform::discovery::identify_gulikit_devices(&observations),
        ),
        Err(error) => ScanOutcome::Unavailable(format!("USB scan failed. {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gulikit_core::identity::IdentificationReport;

    struct Unchanged(Sender<()>);
    impl UsbSource for Unchanged {
        fn may_have_changed(&mut self) -> bool {
            false
        }
        fn scan(&mut self) -> ScanOutcome {
            self.0.send(()).unwrap();
            ScanOutcome::Report(IdentificationReport::NoDevice)
        }
    }

    #[test]
    fn scans_once_at_start_then_answers_each_request_even_without_changes() {
        let (reads, scans) = mpsc::channel();
        let scanner = UsbScanner::spawn(move || Unchanged(reads), Duration::from_mins(1));
        let wait = Duration::from_secs(5);
        assert!(scanner.results.recv_timeout(wait).is_ok());
        assert!(scanner.request());
        assert!(scanner.results.recv_timeout(wait).is_ok());
        assert_eq!(scans.try_iter().count(), 2);
        drop(scanner);
        assert!(
            scans.recv().is_err(),
            "dropping the scanner ends its thread"
        );
    }

    #[test]
    fn paused_scanner_does_not_touch_the_source() {
        let (reads, scans) = mpsc::channel();
        let scanner = UsbScanner::spawn(move || Unchanged(reads), Duration::from_millis(1));
        assert!(scanner.results.recv_timeout(Duration::from_secs(5)).is_ok());
        scanner.set_paused(true);
        let _ = scans.try_iter().count();
        assert!(scanner.request());
        assert!(
            scanner
                .results
                .recv_timeout(Duration::from_millis(50))
                .is_err()
        );
        scanner.set_paused(false);
        assert!(scanner.results.recv_timeout(Duration::from_secs(5)).is_ok());
    }
}
