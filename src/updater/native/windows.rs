use super::super::{ApplicationError as AppError, Request};
use super::engine::{
    NativeBluetoothPort, NativeHost, NativeMainPort, NativeNs35Candidate, NativeSession,
};
use gulikit_core::{package::Component, update::Progress};
use gulikit_platform::{
    acquisition::AcquisitionError,
    discovery::{GuliTxtReadError, NativeCandidate, Snapshot},
    journal::{ReceiptOwner, finalize_record},
    windows::{
        BluetoothSession, MainSession, Session, WindowsNs35Candidate, WindowsNs35Port,
        WindowsProcessLock, create_host_record, discover, discover_ns35, read_attempt,
    },
};
use serde_json::Value;
use std::{fs::File, path::Path};

pub(in crate::updater) enum WindowsHost {}

impl NativeSession<WindowsHost> for Session {
    fn target(&self) -> &NativeCandidate {
        &self.target
    }

    fn create_record(&mut self, path: &Path) -> Result<File, String> {
        Self::create_record(self, path)
    }

    fn main(self) -> Result<MainSession, String> {
        Self::main(self)
    }

    fn bluetooth(self) -> Result<BluetoothSession, AcquisitionError> {
        Self::bluetooth(self)
    }
}

impl NativeMainPort for MainSession {
    fn target(&self) -> &NativeCandidate {
        Self::target(self)
    }

    fn with_untested(self, untested: bool) -> Self {
        Self::with_untested(self, untested)
    }

    fn read_version_classified(&mut self) -> Result<Vec<u8>, GuliTxtReadError> {
        Self::read_version_classified(self)
    }
}

impl NativeBluetoothPort for BluetoothSession {
    fn target(&self) -> &NativeCandidate {
        Self::target(self)
    }

    fn create_record(&mut self, path: &Path) -> Result<File, String> {
        Self::create_record(self, path)
    }

    fn read_info(&mut self) -> Result<Vec<u8>, String> {
        Self::read_info(self)
    }

    fn surrender(self) {
        Self::surrender(self);
    }
}

impl NativeNs35Candidate for WindowsNs35Candidate {
    fn vendor(&self) -> u16 {
        self.vendor
    }

    fn to_native_candidate(&self) -> NativeCandidate {
        Self::to_native_candidate(self)
    }
}

impl NativeHost for WindowsHost {
    const REQUIRES_MAIN_LEASE: bool = false;

    type Session = Session;
    type MainSession = MainSession;
    type BluetoothSession = BluetoothSession;
    type Ns35Candidate = WindowsNs35Candidate;
    type Ns35Port = WindowsNs35Port;
    type Lease = WindowsProcessLock;

    fn discover() -> Result<Snapshot, String> {
        discover()
    }

    fn open_session(confirmed: bool, component: Component) -> Result<Self::Session, String> {
        Session::open(confirmed, component)
    }

    fn open_main_worker(
        confirmed: bool,
        component: Component,
        lease: Self::Lease,
    ) -> Result<Self::Session, String> {
        Session::open_with_lock(confirmed, component, lease)
    }

    fn discover_ns35() -> Result<Vec<Self::Ns35Candidate>, String> {
        discover_ns35()
    }

    fn open_ns35(candidate: &Self::Ns35Candidate) -> Result<Self::Ns35Port, String> {
        WindowsNs35Port::open(candidate)
    }

    fn acquire_lock() -> Result<Self::Lease, String> {
        WindowsProcessLock::acquire()
    }

    fn create_host_record(path: &Path) -> Result<File, String> {
        create_host_record(path, &[])
    }

    fn read_attempt(path: &Path) -> Result<Vec<u8>, String> {
        read_attempt(path)
    }

    fn finalize_record(file: &mut File, _owner: Option<ReceiptOwner>, event: Value) -> Value {
        finalize_record(file, event)
    }
}

pub(in crate::updater) type Interactive = super::engine::Interactive<WindowsHost>;

pub(in crate::updater) fn execute(
    request: Request,
    main_lease: Option<WindowsProcessLock>,
    receipt_owner: Option<ReceiptOwner>,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(Progress),
) -> Result<Value, AppError> {
    super::engine::execute::<WindowsHost>(request, main_lease, receipt_owner, cancelled, progress)
}
