//! Manual, read-only release-note comparison, independent of the updater worker.
use super::{AppWindow, ReleaseNote};
use gulikit_core::{
    changelog::{self, Direction},
    package::{Component, Model},
};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

fn compare(ui: &AppWindow) {
    let component = if ui.get_changelog_bluetooth() {
        Component::Bluetooth
    } else {
        Component::Main
    };
    let (from, to) = (ui.get_changelog_from(), ui.get_changelog_to());
    match changelog::compare(Model::Kk3Max, component, &from, &to) {
        Ok(comparison) => {
            let releases: Vec<_> = comparison
                .releases()
                .iter()
                .map(|release| ReleaseNote {
                    heading: release.release_date.map_or_else(
                        || slint::format!("Version {}", release.version),
                        |date| slint::format!("Version {} · {date}", release.version),
                    ),
                    changes: release
                        .changes
                        .iter()
                        .map(|change| format!("• {change}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                        .into(),
                    source: release.source_url.into(),
                })
                .collect();
            let summary = match comparison.direction() {
                Direction::Unchanged => slint::format!("No version change at {from}"),
                _ if releases.is_empty() => {
                    slint::format!("No recorded notes between {from} and {to}")
                }
                Direction::Upgrade => slint::format!("Changes added from {from} to {to}"),
                Direction::Downgrade => {
                    slint::format!("Changes removed going back from {from} to {to}")
                }
            };
            ui.set_changelog_summary(summary);
            ui.set_changelog_coverage(changelog::COVERAGE_NOTICE.into());
            ui.set_changelog_error(SharedString::new());
            ui.set_changelog_releases(ModelRc::new(VecModel::from(releases)));
        }
        Err(error) => {
            ui.set_changelog_releases(ModelRc::default());
            ui.set_changelog_error(slint::format!("{error}"));
        }
    }
}

fn select_component(ui: &AppWindow, bluetooth: bool) {
    ui.set_changelog_bluetooth(bluetooth);
    let (from, to) = if bluetooth {
        ("3.23", "5.07")
    } else {
        ("5.8", "5.9")
    };
    ui.set_changelog_from(from.into());
    ui.set_changelog_to(to.into());
    compare(ui);
}

pub(super) fn bind(ui: &AppWindow) {
    let weak = ui.as_weak();
    ui.on_open_changelog(move || {
        if let Some(ui) = weak.upgrade() {
            let state = ui.get_state();
            let component = if state.bluetooth {
                Component::Bluetooth
            } else {
                Component::Main
            };
            if state.connected
                && changelog::compare(Model::Kk3Max, component, &state.installed, &state.target)
                    .is_ok()
            {
                ui.set_changelog_bluetooth(state.bluetooth);
                ui.set_changelog_from(state.installed);
                ui.set_changelog_to(state.target);
                compare(&ui);
            } else {
                select_component(&ui, state.bluetooth);
            }
        }
    });
    let weak = ui.as_weak();
    ui.on_select_changelog_component(move |bluetooth| {
        if let Some(ui) = weak.upgrade() {
            select_component(&ui, bluetooth);
        }
    });
    let weak = ui.as_weak();
    ui.on_compare_changelog(move || {
        if let Some(ui) = weak.upgrade() {
            compare(&ui);
        }
    });
}
