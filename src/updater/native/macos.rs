use super::super::{ApplicationError as AppError, Request};
use super::engine::{
    NativeBluetoothPort, NativeHost, NativeMainPort, NativeNs35Candidate, NativeSession,
};
use gulikit_core::{package::Component, update::Progress};
use gulikit_platform::{
    acquisition::AcquisitionError,
    discovery::{GuliTxtReadError, NativeCandidate, Snapshot},
    journal::{
        ReceiptOwner, create_host_record, finalize_record, finalize_record_for_owner, read_attempt,
    },
    lock::ProcessLock,
    macos::{
        BluetoothSession, MacOsNs35Port, MainSession, Ns35Candidate, Session, discover,
        discover_ns35,
    },
};
use serde_json::Value;
use std::{fs::File, path::Path};

pub(in crate::updater) enum MacOsHost {}

impl NativeSession<MacOsHost> for Session {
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

impl NativeNs35Candidate for Ns35Candidate {
    fn vendor(&self) -> u16 {
        self.vendor
    }

    fn to_native_candidate(&self) -> NativeCandidate {
        Self::to_native_candidate(self)
    }
}

impl NativeHost for MacOsHost {
    const REQUIRES_MAIN_LEASE: bool = true;

    type Session = Session;
    type MainSession = MainSession;
    type BluetoothSession = BluetoothSession;
    type Ns35Candidate = Ns35Candidate;
    type Ns35Port = MacOsNs35Port;
    type Lease = ProcessLock;

    fn discover() -> Result<Snapshot, String> {
        discover()
    }

    fn open_session(confirmed: bool, component: Component) -> Result<Self::Session, String> {
        Session::open(confirmed, component)
    }

    fn open_main_worker(
        confirmed: bool,
        _component: Component,
        lease: Self::Lease,
    ) -> Result<Self::Session, String> {
        Session::open_main_worker(confirmed, lease)
    }

    fn discover_ns35() -> Result<Vec<Self::Ns35Candidate>, String> {
        discover_ns35()
    }

    fn open_ns35(candidate: &Self::Ns35Candidate) -> Result<Self::Ns35Port, String> {
        MacOsNs35Port::open(candidate)
    }

    fn acquire_lock() -> Result<Self::Lease, String> {
        ProcessLock::acquire()
    }

    fn create_host_record(path: &Path) -> Result<File, String> {
        create_host_record(path, &[])
    }

    fn read_attempt(path: &Path) -> Result<Vec<u8>, String> {
        read_attempt(path)
    }

    fn finalize_record(file: &mut File, owner: Option<ReceiptOwner>, event: Value) -> Value {
        match owner {
            Some(owner) => finalize_record_for_owner(file, event, owner),
            None => finalize_record(file, event),
        }
    }

    fn dispatch_interactive_fallback(
        request: Request,
        receipt_owner: Option<ReceiptOwner>,
        cancelled: &mut dyn FnMut() -> bool,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<Value, AppError> {
        super::super::execute_frontend(request, receipt_owner, cancelled, progress)
    }
}

pub(in crate::updater) type Interactive = super::engine::Interactive<MacOsHost>;

pub(in crate::updater) fn execute(
    request: Request,
    main_lease: Option<ProcessLock>,
    receipt_owner: Option<ReceiptOwner>,
    cancelled: &mut dyn FnMut() -> bool,
    progress: &mut dyn FnMut(Progress),
) -> Result<Value, AppError> {
    super::engine::execute::<MacOsHost>(request, main_lease, receipt_owner, cancelled, progress)
}
