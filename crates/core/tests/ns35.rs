use gulikit_core::ns35::{
    APP_SLICE_LEN, APP_SLICE_OFFSET, BASE_VERSION_SLICE_OFFSET, BOOTLOADER_ORDER_SWAP_THRESHOLD,
    CHUNK_COUNT, CHUNK_SIZE, CONTROL_TIMEOUT, ERASE_WAIT, FULL_IMAGE_SIZE, NS35_BOOTLOADER_VID_PID,
    NS35_NORMAL_VID_PID, Ns35Error, Ns35IoError, Ns35IoErrorKind, Ns35Port, Ns35Version,
    POST_WRITE_WAIT, PREPARE, READ_VERSION, RELEASE_VERSION_SLICE_OFFSETS, RESTART,
    SELECT_AND_ERASE, START_SESSION, TRAILER_CRC_END, TRAILER_CRC_START, TRAILER_OFFSET,
    VERIFY_POLL_TIMEOUT, WRITE_CHUNK_REQUEST, WRITE_CHUNK_REQUEST_TYPE, WRITE_CHUNK_VALUE,
    ZERO_PAYLOAD, crc32_jamcrc, extract_app_payload, extract_base_version, extract_release_version,
    flash_ns35, read_version, verify_app_trailer, write_chunk_request,
};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    In {
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        len: usize,
        timeout: Duration,
    },
    Out {
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: Vec<u8>,
        timeout: Duration,
    },
    Sleep(Duration),
    Reopen,
}

struct FakePort {
    events: Vec<Event>,
    version_responses: VecDeque<Result<[u8; 8], Ns35IoError>>,
    default_version_response: Result<[u8; 8], Ns35IoError>,
    version_response_len: Option<usize>,
    fail_chunk_at: Option<(usize, Ns35IoError)>,
    short_chunk_at: Option<(usize, usize)>,
    restart_error: Option<Ns35IoError>,
    reopen_failures_before_ok: usize,
    chunk_attempts: Vec<usize>,
    chunks_seen: usize,
    clock_start: Instant,
    elapsed: Duration,
}

impl FakePort {
    fn new(initial: [u8; 8], post_restart: [u8; 8]) -> Self {
        Self {
            events: Vec::new(),
            version_responses: VecDeque::from([Ok(initial)]),
            default_version_response: Ok(post_restart),
            version_response_len: None,
            fail_chunk_at: None,
            short_chunk_at: None,
            restart_error: None,
            reopen_failures_before_ok: 0,
            chunk_attempts: Vec::new(),
            chunks_seen: 0,
            clock_start: Instant::now(),
            elapsed: Duration::ZERO,
        }
    }

    fn with_version_queue(mut self, queue: Vec<Result<[u8; 8], Ns35IoError>>) -> Self {
        self.version_responses = queue.into();
        self
    }

    fn chunk_out_events(&self) -> Vec<(u16, &[u8])> {
        self.events
            .iter()
            .filter_map(|event| match event {
                Event::Out {
                    request_type,
                    request,
                    value,
                    index,
                    data,
                    ..
                } if *request_type == WRITE_CHUNK_REQUEST_TYPE
                    && *request == WRITE_CHUNK_REQUEST
                    && *value == WRITE_CHUNK_VALUE =>
                {
                    Some((*index, data.as_slice()))
                }
                _ => None,
            })
            .collect()
    }
}

impl Ns35Port for FakePort {
    fn control_in(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        buf: &mut [u8],
        timeout: Duration,
    ) -> Result<usize, Ns35IoError> {
        self.events.push(Event::In {
            request_type,
            request,
            value,
            index,
            len: buf.len(),
            timeout,
        });

        if (request_type, request, value, index)
            == (
                READ_VERSION.request_type,
                READ_VERSION.request,
                READ_VERSION.value,
                READ_VERSION.index,
            )
        {
            let resp = self
                .version_responses
                .pop_front()
                .unwrap_or_else(|| self.default_version_response.clone())?;
            let copy_len = self
                .version_response_len
                .unwrap_or(resp.len())
                .min(resp.len())
                .min(buf.len());
            buf[..copy_len].copy_from_slice(&resp[..copy_len]);
            return Ok(copy_len);
        }

        if (request_type, request, value, index)
            == (
                RESTART.request_type,
                RESTART.request,
                RESTART.value,
                RESTART.index,
            )
        {
            if let Some(err) = self.restart_error.clone() {
                return Err(err);
            }
            buf.fill(0);
            return Ok(buf.len());
        }

        panic!(
            "unexpected control_in({request_type:#04x}, {request:#04x}, {value:#06x}, {index:#06x})"
        );
    }

    fn control_out(
        &mut self,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
        timeout: Duration,
    ) -> Result<usize, Ns35IoError> {
        self.events.push(Event::Out {
            request_type,
            request,
            value,
            index,
            data: data.to_vec(),
            timeout,
        });

        if request_type == WRITE_CHUNK_REQUEST_TYPE
            && request == WRITE_CHUNK_REQUEST
            && value == WRITE_CHUNK_VALUE
        {
            let chunk_index = self.chunks_seen;
            self.chunk_attempts.push(chunk_index);
            if let Some((target, err)) = &self.fail_chunk_at
                && *target == chunk_index
            {
                return Err(err.clone());
            }
            if let Some((target, short_len)) = self.short_chunk_at
                && target == chunk_index
            {
                return Ok(short_len);
            }
            self.chunks_seen += 1;
        }

        Ok(data.len())
    }

    fn sleep(&mut self, duration: Duration) {
        self.events.push(Event::Sleep(duration));
        self.elapsed = self.elapsed.saturating_add(duration);
    }

    fn reopen_after_restart(&mut self, _timeout: Duration) -> Result<(), Ns35IoError> {
        self.events.push(Event::Reopen);
        if self.reopen_failures_before_ok > 0 {
            self.reopen_failures_before_ok -= 1;
            return Err(Ns35IoError::new(
                Ns35IoErrorKind::Disconnected,
                0,
                "device still re-enumerating",
            ));
        }
        Ok(())
    }

    fn now(&self) -> Instant {
        self.clock_start + self.elapsed
    }
}

fn build_synthetic_firmware(release: [u8; 3]) -> Vec<u8> {
    let mut img = vec![0xAAu8; FULL_IMAGE_SIZE];

    // Fill prefix (0x00000..0x1C000) with a sentinel byte so tests prove it is never flashed.
    img[..APP_SLICE_OFFSET].fill(0xDE);

    // Fill app slice (0x1C000..0x3C000) with a deterministic pattern varying by chunk index.
    for chunk_idx in 0..CHUNK_COUNT {
        let start = APP_SLICE_OFFSET + chunk_idx * CHUNK_SIZE;
        let idx_bytes = u32::try_from(chunk_idx).unwrap().to_le_bytes();
        for byte_off in 0..CHUNK_SIZE {
            img[start + byte_off] = idx_bytes[byte_off % 4] ^ u8::try_from(byte_off).unwrap();
        }
    }

    // Write base version (00 7E 00) and release version bytes.
    let base_off = APP_SLICE_OFFSET + BASE_VERSION_SLICE_OFFSET;
    img[base_off..base_off + 3].copy_from_slice(&[0x00, 0x7E, 0x00]);
    for (i, &slice_off) in RELEASE_VERSION_SLICE_OFFSETS.iter().enumerate() {
        img[APP_SLICE_OFFSET + slice_off] = release[i];
    }

    // Compute and store valid CRC-32/JAMCRC trailer for slice[0x1F000..0x1FFFC].
    let crc = crc32_jamcrc(
        &img[APP_SLICE_OFFSET + TRAILER_CRC_START..APP_SLICE_OFFSET + TRAILER_CRC_END],
    );
    let trailer_off = APP_SLICE_OFFSET + TRAILER_OFFSET;
    img[trailer_off..trailer_off + 4].copy_from_slice(&crc.to_le_bytes());

    img
}

fn out_zero_event(req: gulikit_core::ns35::Ep0Request) -> Event {
    Event::Out {
        request_type: req.request_type,
        request: req.request,
        value: req.value,
        index: req.index,
        data: ZERO_PAYLOAD.to_vec(),
        timeout: CONTROL_TIMEOUT,
    }
}

#[test]
fn protocol_constants_match_reverse_engineered_spec() {
    assert_eq!(NS35_NORMAL_VID_PID, (0x343c, 0x0000));
    assert_eq!(NS35_BOOTLOADER_VID_PID, (0x1f29, 0x0000));
    assert_eq!(FULL_IMAGE_SIZE, 245_760);
    assert_eq!(APP_SLICE_OFFSET, 0x1C000);
    assert_eq!(APP_SLICE_LEN, 0x20000);
    assert_eq!(CHUNK_SIZE, 32);
    assert_eq!(CHUNK_COUNT, 4096);
    assert_eq!(BOOTLOADER_ORDER_SWAP_THRESHOLD, 0x1009);
    assert_eq!(ERASE_WAIT, Duration::from_millis(1000));
    assert_eq!(POST_WRITE_WAIT, Duration::from_millis(1500));
    assert_eq!(VERIFY_POLL_TIMEOUT, Duration::from_secs(20));
    assert_eq!(crc32_jamcrc(b"123456789"), 0x340B_C6D9);

    assert_eq!(write_chunk_request(0x0000).index, 0x0000);
    assert_eq!(write_chunk_request(0xFFE0).index, 0xFFE0);
    assert_eq!(write_chunk_request(0x10000).index, 0x0000);
    assert_eq!(write_chunk_request(0x1FFE0).index, 0xFFE0);
}

#[test]
fn version_parsing_formatting_and_order_threshold() {
    let normal = Ns35Version::parse_response([0x42, 0x00, 0x7E, 0x10, 1, 2, 3, 4]);
    assert_eq!(normal.bytes, [0x00, 0x7E, 0x10]);
    assert_eq!(normal.raw_u24(), 0x00_7E_10);
    assert_eq!(normal.order_key(), 0x007E);
    assert_eq!(normal.to_string(), "00.00.7E.10");
    assert!(!normal.is_bootloader_order());
    assert!(!normal.is_test_build());
    assert_eq!(normal, Ns35Version::V00_00_7E_10);

    // Counter byte b[0] is ignored for equality.
    let same_diff_counter =
        Ns35Version::parse_response([0x99, 0x00, 0x7E, 0x10, 0xFF, 0xFF, 0xFF, 0xFF]);
    assert_eq!(normal, same_diff_counter);

    let below_threshold = Ns35Version::new(0x10, 0x08, 0x00);
    assert!(!below_threshold.is_bootloader_order());

    let at_threshold = Ns35Version::new(0x10, 0x09, 0x00);
    assert!(at_threshold.is_bootloader_order());

    let bootloader = Ns35Version::parse_response([0x00, 0xFF, 0x00, 0x0F, 0, 0, 0, 0]);
    assert!(bootloader.is_bootloader_order());
    assert_eq!(bootloader.order_key(), 0xFF00);
    assert_eq!(bootloader.to_string(), "3F.06.00.0F");

    let test_build = Ns35Version::new(0x00, 0x7E, 0xF0);
    assert!(test_build.is_test_build());
}

#[test]
fn firmware_extraction_and_validation_checks_bounds_trailer_and_versions() {
    let fw = build_synthetic_firmware([0x00, 0x7E, 0x10]);
    let slice = extract_app_payload(&fw).expect("valid slice");
    assert_eq!(slice.len(), APP_SLICE_LEN);
    assert_eq!(slice, &fw[APP_SLICE_OFFSET..FULL_IMAGE_SIZE]);
    assert!(verify_app_trailer(slice).is_ok());
    assert_eq!(extract_base_version(slice).unwrap(), [0x00, 0x7E, 0x00]);
    assert_eq!(
        extract_release_version(slice).unwrap(),
        Ns35Version::V00_00_7E_10
    );

    // Wrong-size images (including raw 128 KiB slice or truncated file) are rejected.
    assert_eq!(
        extract_app_payload(&fw[..APP_SLICE_LEN]).unwrap_err(),
        Ns35Error::InvalidImageSize {
            expected: FULL_IMAGE_SIZE,
            actual: APP_SLICE_LEN,
        }
    );
    assert_eq!(
        extract_app_payload(&fw[..FULL_IMAGE_SIZE - 1]).unwrap_err(),
        Ns35Error::InvalidImageSize {
            expected: FULL_IMAGE_SIZE,
            actual: FULL_IMAGE_SIZE - 1,
        }
    );

    // Corrupt trailer is rejected before any USB command is emitted.
    let mut bad_crc_fw = fw.clone();
    *bad_crc_fw.last_mut().unwrap() ^= 0xFF;
    let mut port = FakePort::new(
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    );
    let err = flash_ns35(
        &mut port,
        &bad_crc_fw,
        Some(&Ns35Version::V00_00_7E_10),
        &mut |_, _| {},
        &mut || false,
    )
    .unwrap_err();
    assert!(matches!(err, Ns35Error::InvalidTrailerCrc { .. }));
    assert!(
        port.events.is_empty(),
        "must not send any USB command on bad image"
    );

    // Truncated firmware sends zero USB commands.
    let err = flash_ns35(
        &mut port,
        &fw[..100],
        Some(&Ns35Version::V00_00_7E_10),
        &mut |_, _| {},
        &mut || false,
    )
    .unwrap_err();
    assert!(matches!(err, Ns35Error::InvalidImageSize { .. }));
    assert!(
        port.events.is_empty(),
        "must not send any USB command on wrong-size image"
    );
}

#[test]
fn normal_mode_exact_wire_sequence_and_128kib_slice() {
    let fw = build_synthetic_firmware([0x00, 0x7E, 0x10]);
    let expected_slice = extract_app_payload(&fw).unwrap();
    let expected_ver = Ns35Version::V00_00_7E_10;
    let mut port = FakePort::new(
        [0x07, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
        [0x08, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    );
    let mut progress_calls = Vec::new();

    let report = flash_ns35(
        &mut port,
        &fw,
        Some(&expected_ver),
        &mut |done, total| progress_calls.push((done, total)),
        &mut || false,
    )
    .expect("normal flash succeeds");

    assert_eq!(report.initial_version, expected_ver);
    assert!(!report.swapped_init_order);
    assert_eq!(report.chunks_written, 4096);
    assert_eq!(report.post_restart_version, Some(expected_ver));
    assert!(report.verified);
    assert_eq!(progress_calls.len(), 4096);
    assert_eq!(progress_calls[0], (1, 4096));
    assert_eq!(progress_calls[4095], (4096, 4096));

    // Verify exact prefix events: Read version -> Prepare -> Start session -> Erase -> Sleep 1s.
    assert_eq!(
        port.events[0],
        Event::In {
            request_type: READ_VERSION.request_type,
            request: READ_VERSION.request,
            value: READ_VERSION.value,
            index: READ_VERSION.index,
            len: 8,
            timeout: CONTROL_TIMEOUT,
        }
    );
    assert_eq!(port.events[1], out_zero_event(PREPARE));
    assert_eq!(port.events[2], out_zero_event(START_SESSION));
    assert_eq!(port.events[3], out_zero_event(SELECT_AND_ERASE));
    assert_eq!(port.events[4], Event::Sleep(ERASE_WAIT));

    // Verify all 4096 chunks carry the exact 128 KiB app slice and wrapped wIndex.
    let chunks = port.chunk_out_events();
    assert_eq!(chunks.len(), CHUNK_COUNT);
    let mut reconstructed = Vec::with_capacity(APP_SLICE_LEN);
    for (idx, (w_index, data)) in chunks.iter().enumerate() {
        let expected_index = u16::try_from((idx * CHUNK_SIZE) & 0xFFFF).unwrap();
        assert_eq!(*w_index, expected_index, "wrong wIndex at chunk {idx}");
        assert_eq!(data.len(), CHUNK_SIZE);
        reconstructed.extend_from_slice(data);
    }
    assert_eq!(reconstructed, expected_slice);
    assert_eq!(chunks[2048].0, 0x0000);
    assert_eq!(chunks[4095].0, 0xFFE0);

    // Verify suffix events: Sleep 1.5s -> Restart -> Reopen -> Verify version read.
    let after_chunks = &port.events[5 + CHUNK_COUNT..];
    assert_eq!(after_chunks[0], Event::Sleep(POST_WRITE_WAIT));
    assert_eq!(
        after_chunks[1],
        Event::In {
            request_type: RESTART.request_type,
            request: RESTART.request,
            value: RESTART.value,
            index: RESTART.index,
            len: 8,
            timeout: CONTROL_TIMEOUT,
        }
    );
    assert_eq!(after_chunks[2], Event::Reopen);
    assert!(matches!(
        after_chunks[3],
        Event::In {
            request_type: 0xC0,
            request: 0x12,
            value: 0x0001,
            index: 0x00C0,
            len: 8,
            ..
        }
    ));
}

#[test]
fn bootloader_mode_swaps_start_session_before_prepare() {
    let fw = build_synthetic_firmware([0x00, 0x7E, 0x10]);
    let expected_ver = Ns35Version::V00_00_7E_10;
    // Bootloader reports FF 00 0F (order_key = 0xFF00 >= 0x1009).
    let mut port = FakePort::new(
        [0x01, 0xFF, 0x00, 0x0F, 0, 0, 0, 0],
        [0x02, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    );

    let report = flash_ns35(
        &mut port,
        &fw,
        Some(&expected_ver),
        &mut |_, _| {},
        &mut || false,
    )
    .expect("bootloader flash succeeds");

    assert!(report.swapped_init_order);
    assert_eq!(report.initial_version, Ns35Version::new(0xFF, 0x00, 0x0F));
    assert!(report.verified);

    // START_SESSION (0x20) MUST precede PREPARE (0x12).
    assert_eq!(
        port.events[1],
        Event::Out {
            request_type: START_SESSION.request_type,
            request: START_SESSION.request,
            value: START_SESSION.value,
            index: START_SESSION.index,
            data: ZERO_PAYLOAD.to_vec(),
            timeout: CONTROL_TIMEOUT,
        }
    );
    assert_eq!(
        port.events[2],
        Event::Out {
            request_type: PREPARE.request_type,
            request: PREPARE.request,
            value: PREPARE.value,
            index: PREPARE.index,
            data: ZERO_PAYLOAD.to_vec(),
            timeout: CONTROL_TIMEOUT,
        }
    );
    assert_eq!(
        port.events[3],
        Event::Out {
            request_type: SELECT_AND_ERASE.request_type,
            request: SELECT_AND_ERASE.request,
            value: SELECT_AND_ERASE.value,
            index: SELECT_AND_ERASE.index,
            data: ZERO_PAYLOAD.to_vec(),
            timeout: CONTROL_TIMEOUT,
        }
    );
}

#[test]
fn chunk_write_error_never_retries_a_single_chunk() {
    let fw = build_synthetic_firmware([0x00, 0x7E, 0x10]);
    let mut port = FakePort::new(
        [0, 0x00, 0x7E, 0x00, 0, 0, 0, 0],
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    );
    port.fail_chunk_at = Some((
        42,
        Ns35IoError::new(Ns35IoErrorKind::Timeout, 0, "simulated USB timeout"),
    ));

    let err = flash_ns35(
        &mut port,
        &fw,
        Some(&Ns35Version::V00_00_7E_10),
        &mut |_, _| {},
        &mut || false,
    )
    .unwrap_err();

    match err {
        Ns35Error::WriteFailed {
            chunk_index,
            offset,
            source,
        } => {
            assert_eq!(chunk_index, 42);
            assert_eq!(offset, 42 * CHUNK_SIZE);
            assert_eq!(source.kind, Ns35IoErrorKind::Timeout);
        }
        other => panic!("expected WriteFailed, got {other:?}"),
    }

    // Exactly chunks 0..=42 attempted once each: zero retries!
    assert_eq!(port.chunk_attempts.len(), 43);
    assert_eq!(port.chunk_attempts, (0..=42).collect::<Vec<_>>());
    assert_eq!(port.chunk_out_events().len(), 43);

    // Short transfer on a chunk also aborts immediately without retry.
    let mut short_port = FakePort::new(
        [0, 0x00, 0x7E, 0x00, 0, 0, 0, 0],
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    );
    short_port.short_chunk_at = Some((7, 16));
    let short_err = flash_ns35(
        &mut short_port,
        &fw,
        Some(&Ns35Version::V00_00_7E_10),
        &mut |_, _| {},
        &mut || false,
    )
    .unwrap_err();
    assert!(matches!(
        short_err,
        Ns35Error::WriteFailed {
            chunk_index: 7,
            offset: 224,
            source: Ns35IoError {
                kind: Ns35IoErrorKind::ShortTransfer,
                actual: 16,
                ..
            }
        }
    ));
    assert_eq!(short_port.chunk_attempts, (0..=7).collect::<Vec<_>>());
}

#[test]
fn restart_disconnect_is_tolerated_and_transient_boot_version_is_polled() {
    let fw = build_synthetic_firmware([0x00, 0x7E, 0x10]);
    let expected = Ns35Version::V00_00_7E_10;
    let mut port = FakePort::new(
        [0, 0x00, 0x7E, 0x00, 0, 0, 0, 0],
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    )
    .with_version_queue(vec![
        // Initial read
        Ok([0, 0x00, 0x7E, 0x00, 0, 0, 0, 0]),
        // Transient early-boot read (00.00.7E.00) must keep polling!
        Ok([1, 0x00, 0x7E, 0x00, 0, 0, 0, 0]),
        // Final release version arrives
        Ok([2, 0x00, 0x7E, 0x10, 0, 0, 0, 0]),
    ]);
    port.restart_error = Some(Ns35IoError::new(
        Ns35IoErrorKind::Disconnected,
        0,
        "device detached on restart",
    ));
    port.reopen_failures_before_ok = 2;

    let report = flash_ns35(&mut port, &fw, Some(&expected), &mut |_, _| {}, &mut || {
        false
    })
    .expect("flash succeeds despite restart disconnect and transient boot version");

    assert!(report.verified);
    assert_eq!(report.post_restart_version, Some(expected));
    assert_eq!(report.chunks_written, 4096);
}

#[test]
fn post_restart_verification_mismatch_and_timeout_fail_honestly() {
    let fw = build_synthetic_firmware([0x00, 0x7E, 0x10]);
    let expected = Ns35Version::V00_00_7E_10;

    // Device comes back reporting wrong version until deadline.
    let mut mismatch_port = FakePort::new(
        [0, 0x00, 0x7E, 0x00, 0, 0, 0, 0],
        [0, 0x00, 0x7E, 0x05, 0, 0, 0, 0],
    );
    let err = flash_ns35(
        &mut mismatch_port,
        &fw,
        Some(&expected),
        &mut |_, _| {},
        &mut || false,
    )
    .unwrap_err();
    assert_eq!(
        err,
        Ns35Error::VerifyMismatch {
            expected,
            actual: Ns35Version::new(0x00, 0x7E, 0x05),
        }
    );

    // Device never responds after restart -> VerifyTimeout (never false success!).
    let mut timeout_port = FakePort::new(
        [0, 0x00, 0x7E, 0x00, 0, 0, 0, 0],
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    );
    timeout_port.default_version_response = Err(Ns35IoError::new(
        Ns35IoErrorKind::Disconnected,
        0,
        "device missing",
    ));
    let err = flash_ns35(
        &mut timeout_port,
        &fw,
        Some(&expected),
        &mut |_, _| {},
        &mut || false,
    )
    .unwrap_err();
    assert_eq!(
        err,
        Ns35Error::VerifyTimeout {
            timeout: VERIFY_POLL_TIMEOUT,
        }
    );
}

#[test]
fn cancellation_before_erase_prevents_destructive_usb_commands() {
    let fw = build_synthetic_firmware([0x00, 0x7E, 0x10]);
    let mut port = FakePort::new(
        [0, 0x00, 0x7E, 0x00, 0, 0, 0, 0],
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    );
    // Cancel on the check immediately before SELECT_AND_ERASE (3rd check: pre-read, pre-init, pre-erase).
    let mut checks = 0usize;
    let err = flash_ns35(
        &mut port,
        &fw,
        Some(&Ns35Version::V00_00_7E_10),
        &mut |_, _| {},
        &mut || {
            checks += 1;
            checks >= 3
        },
    )
    .unwrap_err();
    assert_eq!(err, Ns35Error::Cancelled);
    assert!(
        !port.events.iter().any(|event| matches!(
            event,
            Event::Out {
                request_type: 0x40,
                request: 0x13,
                ..
            } | Event::Out {
                request_type: 0x40,
                request: 0x11,
                ..
            }
        )),
        "erase and write commands must never be emitted after cancellation before erase"
    );
}

#[test]
fn read_version_rejects_short_response_and_propagates_io_error() {
    let mut port = FakePort::new(
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    );
    assert_eq!(read_version(&mut port).unwrap(), Ns35Version::V00_00_7E_10);

    port.version_response_len = Some(4);
    assert_eq!(
        read_version(&mut port),
        Err(Ns35Error::ShortVersionResponse { actual: 4 })
    );

    port.version_response_len = None;
    port.default_version_response = Err(Ns35IoError::new(
        Ns35IoErrorKind::Stall,
        0,
        "endpoint stalled",
    ));
    assert!(matches!(
        read_version(&mut port),
        Err(Ns35Error::VersionReadFailed(Ns35IoError {
            kind: Ns35IoErrorKind::Stall,
            ..
        }))
    ));
}

#[test]
fn flash_without_expected_version_reports_unverified_post_restart_version() {
    let fw = build_synthetic_firmware([0x00, 0x7E, 0x10]);
    let mut port = FakePort::new(
        [0, 0xFF, 0x00, 0x0F, 0, 0, 0, 0],
        [0, 0x00, 0x7E, 0x10, 0, 0, 0, 0],
    );
    let report = flash_ns35(&mut port, &fw, None, &mut |_, _| {}, &mut || false)
        .expect("flash succeeds without expected version");
    assert!(report.swapped_init_order);
    assert_eq!(report.chunks_written, 4096);
    assert_eq!(report.post_restart_version, Some(Ns35Version::V00_00_7E_10));
    assert!(!report.verified);
}
