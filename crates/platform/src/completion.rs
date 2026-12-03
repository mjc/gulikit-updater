use gulikit_core::update::{CompletionDecision, CompletionObservation};

pub(crate) struct MainObservation {
    pub observation: CompletionObservation,
    pub incomplete: Vec<String>,
}

const MAX_TRANSIENT_INCOMPLETE_POLLS: u8 = 16;

/// Wait for the Main mass-storage device to detach after writing.
///
/// While macOS tears down a removable volume as the controller powers off,
/// `DiskArbitration` or `IORegistry` can transiently report an incomplete
/// snapshot before the dying node disappears. Allow a short bounded grace window
/// for those transient snapshots while still rejecting competing arrivals,
/// other candidates, or persistent incompleteness.
pub(crate) fn wait_for_main_detach(
    mut observe: impl FnMut() -> Result<MainObservation, String>,
    mut wait: impl FnMut() -> bool,
) -> Result<bool, String> {
    let mut transient_incomplete = 0_u8;
    loop {
        let current = observe()?;
        match current.observation.decision() {
            CompletionDecision::ExpectedDetach => return Ok(true),
            CompletionDecision::Pending => {
                transient_incomplete = 0;
            }
            CompletionDecision::Invalidated => {
                let transient = !current.observation.discovery_complete
                    && !current.observation.other_candidate_present
                    && current.observation.usb_arrivals == 0
                    && current.observation.usb_events <= 1
                    && transient_incomplete < MAX_TRANSIENT_INCOMPLETE_POLLS;
                if transient {
                    transient_incomplete += 1;
                } else {
                    return Err(format!(
                        "Unexpected topology change or incomplete discovery while awaiting Main completion (selected_present={}, other_candidate={}, usb_events={}, usb_arrivals={}, incomplete={:?})",
                        current.observation.selected_present,
                        current.observation.other_candidate_present,
                        current.observation.usb_events,
                        current.observation.usb_arrivals,
                        current.incomplete
                    ));
                }
            }
        }
        if !wait() {
            return observe()?.observation.at_deadline().map_err(str::to_owned);
        }
    }
}

/// Observe the host registry only. Accepting the last firmware block can reboot
/// the KK3 before its CSW arrives; the registry notification can arrive later.
pub(crate) fn wait_for_expected_reboot(
    mut observe: impl FnMut() -> Result<CompletionObservation, String>,
    mut wait: impl FnMut() -> bool,
) -> Result<bool, String> {
    loop {
        match observe()?.decision() {
            CompletionDecision::ExpectedDetach => return Ok(true),
            CompletionDecision::Invalidated => {
                return Err("Unexpected USB topology while observing the controller reboot".into());
            }
            CompletionDecision::Pending => {}
        }
        if !wait() {
            return observe()?.at_deadline().map_err(str::to_owned);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(present: bool, events: u64) -> CompletionObservation {
        CompletionObservation {
            selected_present: present,
            other_candidate_present: false,
            discovery_complete: true,
            usb_events: events,
            usb_arrivals: 0,
        }
    }

    #[test]
    fn normal_final_block_reboot_waits_for_delayed_registry_removal() {
        for observations in [
            [
                observation(true, 0),
                observation(false, 0),
                observation(false, 1),
            ],
            [
                observation(true, 0),
                observation(true, 1),
                observation(false, 1),
            ],
        ] {
            let mut observations = observations.into_iter();
            let mut waits = 0;
            let detached = wait_for_expected_reboot(
                || Ok(observations.next().expect("bounded host observation")),
                || {
                    waits += 1;
                    assert!(waits <= 2);
                    true
                },
            )
            .unwrap();
            assert!(
                detached,
                "normal reboot may precede the OS removal notification"
            );
            assert_eq!(waits, 2);
        }
    }

    #[test]
    fn no_detach_before_the_deadline_does_not_claim_a_reboot() {
        let mut waits = 0;
        assert!(
            !wait_for_expected_reboot(
                || Ok(observation(true, 0)),
                || {
                    waits += 1;
                    waits < 3
                },
            )
            .unwrap()
        );
        assert_eq!(waits, 3);
    }

    #[test]
    fn deadline_rejects_pending_one_sided_removal_evidence() {
        let pending = observation(true, 1);

        assert!(
            wait_for_expected_reboot(|| Ok(CompletionObservation { ..pending }), || false,)
                .is_err(),
            "one-sided removal evidence at the deadline is invalidated, not a normal timeout"
        );
    }

    #[test]
    fn unrelated_or_incomplete_topology_is_not_a_normal_reboot() {
        for invalid in [
            CompletionObservation {
                usb_arrivals: 1,
                ..observation(false, 1)
            },
            CompletionObservation {
                other_candidate_present: true,
                ..observation(false, 1)
            },
            CompletionObservation {
                discovery_complete: false,
                ..observation(false, 1)
            },
            observation(false, 2),
        ] {
            assert!(
                wait_for_expected_reboot(
                    || Ok(CompletionObservation { ..invalid }),
                    || panic!("invalid topology must stop observation immediately"),
                )
                .is_err()
            );
        }
        assert!(
            wait_for_expected_reboot(
                || Err("host registry unavailable".into()),
                || panic!("an observation error cannot establish a normal reboot"),
            )
            .is_err()
        );
    }

    #[test]
    fn main_detach_tolerates_transient_unmount_incomplete_snapshots_before_clean_detach() {
        let mut polls = [
            MainObservation {
                observation: CompletionObservation {
                    discovery_complete: false,
                    ..observation(true, 0)
                },
                incomplete: vec!["Candidate media description unavailable".into()],
            },
            MainObservation {
                observation: CompletionObservation {
                    discovery_complete: false,
                    ..observation(false, 1)
                },
                incomplete: vec!["USB properties unavailable".into()],
            },
            MainObservation {
                observation: observation(false, 1),
                incomplete: vec![],
            },
        ]
        .into_iter();
        let mut waits = 0;
        let detached = wait_for_main_detach(
            || Ok(polls.next().expect("bounded poll")),
            || {
                waits += 1;
                waits <= 3
            },
        )
        .unwrap();
        assert!(detached);
        assert_eq!(waits, 2);

        // Persistent incomplete discovery beyond the grace window still fails.
        let mut persistent_waits = 0;
        let error = wait_for_main_detach(
            || {
                Ok(MainObservation {
                    observation: CompletionObservation {
                        discovery_complete: false,
                        ..observation(true, 0)
                    },
                    incomplete: vec!["Candidate media description unavailable".into()],
                })
            },
            || {
                persistent_waits += 1;
                true
            },
        )
        .unwrap_err();
        assert!(error.contains("Candidate media description unavailable"));
        assert_eq!(
            persistent_waits,
            usize::from(MAX_TRANSIENT_INCOMPLETE_POLLS)
        );

        // A competing USB arrival still fails immediately.
        assert!(
            wait_for_main_detach(
                || Ok(MainObservation {
                    observation: CompletionObservation {
                        usb_arrivals: 1,
                        ..observation(false, 1)
                    },
                    incomplete: vec![],
                }),
                || panic!("competing arrival must fail immediately"),
            )
            .is_err()
        );
    }
}
