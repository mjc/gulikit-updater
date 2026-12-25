//! Projects products, connected devices and update steps into the Slint views.
use super::{
    AttachedRow, AttachedView, Category, ComponentGuide, ComponentRow, Evidence as UiEvidence,
    ProductRow, ProductView, Step as UiStep, StepIcon as UiStepIcon, UsbPattern,
};
use gulikit_core::{
    changelog,
    identity::ProductCategory,
    package::{Component, Model as FirmwareModel},
};
use gulikit_ui::{
    live::View,
    products::{self, Attached, Evidence, Product, ProductBrowser, Step, StepIcon},
};
use slint::{Model, ModelRc, VecModel};

/// How a device for the active product gets inspected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DeviceAccess {
    /// Attachments are detected and inspected without a click.
    Automatic,
    /// The user starts each inspection.
    OnRequest,
}

/// Update `current` in place where possible so unchanged rows keep focus and scroll position.
pub(super) fn sync<T: Clone + PartialEq + 'static>(current: &mut ModelRc<T>, rows: Vec<T>) {
    if let Some(model) = current.as_any().downcast_ref::<VecModel<T>>()
        && model.row_count() == rows.len()
    {
        for (index, row) in rows.into_iter().enumerate() {
            if model.row_data(index).as_ref() != Some(&row) {
                model.set_row_data(index, row);
            }
        }
        return;
    }
    *current = ModelRc::new(VecModel::from(rows));
}

fn model<T: Clone + 'static>(rows: impl Iterator<Item = T>) -> ModelRc<T> {
    ModelRc::new(rows.collect::<VecModel<T>>())
}

const fn category(category: ProductCategory) -> Category {
    match category {
        ProductCategory::Controller => Category::Controller,
        ProductCategory::Adapter => Category::Adapter,
        ProductCategory::Dock => Category::Dock,
    }
}

const fn icon(icon: Option<StepIcon>) -> UiStepIcon {
    match icon {
        None => UiStepIcon::None,
        Some(StepIcon::Power) => UiStepIcon::Power,
        Some(StepIcon::Cable) => UiStepIcon::Cable,
        Some(StepIcon::Apg) => UiStepIcon::Apg,
        Some(StepIcon::Gear) => UiStepIcon::Gear,
        Some(StepIcon::ButtonA) => UiStepIcon::ButtonA,
        Some(StepIcon::ButtonHome) => UiStepIcon::ButtonHome,
        Some(StepIcon::SideButton) => UiStepIcon::SideButton,
    }
}

const fn evidence(evidence: Evidence) -> UiEvidence {
    match evidence {
        Evidence::Identified => UiEvidence::Identified,
        Evidence::Shared => UiEvidence::Shared,
        Evidence::Conflicting => UiEvidence::Conflicting,
        Evidence::Unrecognized => UiEvidence::Unrecognized,
    }
}

fn steps(steps: Vec<Step>) -> ModelRc<UiStep> {
    model(steps.into_iter().map(|step| UiStep {
        icon: icon(Some(step.icon)),
        second_icon: icon(step.second_icon),
        text: step.text.into(),
    }))
}

fn product_row(product: Product, active: Product, browser: &ProductBrowser) -> ProductRow {
    ProductRow {
        id: product.id.into(),
        name: products::short_name(product).into(),
        code: product.model_code.unwrap_or_default().into(),
        category: category(product.category),
        verified: products::is_hardware_verified(product),
        identified: browser.is_identified(product),
        selected: product == active,
    }
}

pub(super) fn product_rows(browser: &ProductBrowser, active: Product) -> Vec<ProductRow> {
    browser
        .visible()
        .map(|product| product_row(product, active, browser))
        .collect()
}

pub(super) fn attached_rows(browser: &ProductBrowser) -> Vec<AttachedRow> {
    let opened = browser.opened().map(|attached| attached.ancestor);
    browser
        .attached()
        .iter()
        .map(|attached| AttachedRow {
            key: slint::format!("{}", attached.ancestor),
            title: attached.title.as_str().into(),
            detail: attached.detail.as_str().into(),
            evidence: evidence(attached.evidence),
            selected: opened == Some(attached.ancestor),
        })
        .collect()
}

pub(super) fn attached_view(
    attached: &Attached,
    active: Product,
    browser: &ProductBrowser,
) -> AttachedView {
    AttachedView {
        title: attached.title.as_str().into(),
        detail: attached.detail.as_str().into(),
        reason: attached.reason.as_str().into(),
        evidence: evidence(attached.evidence),
        candidates: model(
            attached
                .candidates
                .iter()
                .map(|product| product_row(product, active, browser)),
        ),
    }
}

pub(super) fn component_rows(view: &View<'_>) -> Vec<ComponentRow> {
    view.product
        .components
        .iter()
        .map(|spec| {
            let component = products::component_slot(&spec.component);
            ComponentRow {
                title: products::component_title(&spec.component).into(),
                version: match component {
                    Component::Main => view.main_version,
                    Component::Bluetooth => view.bt_version,
                }
                .into(),
                bluetooth: component == Component::Bluetooth,
                selected: component == view.component,
            }
        })
        .collect()
}

/// Whether recorded vendor release notes exist for this product.
fn has_release_notes(product: Product) -> bool {
    // The changelog is keyed by firmware model, which covers the KK3 Max only.
    product == products::kk3_max()
        && changelog::compare(FirmwareModel::Kk3Max, Component::Main, "5.8", "5.9").is_ok()
}

pub(super) fn product_view(
    product: Product,
    component: Component,
    browser: &ProductBrowser,
    access: DeviceAccess,
) -> ProductView {
    let verified = products::is_hardware_verified(product);
    let spec = products::component_spec(product, component);
    ProductView {
        id: product.id.into(),
        name: products::short_name(product).into(),
        code: product.model_code.unwrap_or_default().into(),
        category: category(product.category),
        category_name: products::category_name(product.category).into(),
        verified,
        has_notes: has_release_notes(product),
        connect_hint: match access {
            DeviceAccess::Automatic => {
                "Keep it connected. The updater detects it and reads the installed version."
            }
            DeviceAccess::OnRequest => "Keep it connected, then choose Inspect device.",
        }
        .into(),
        entry: steps(spec.map_or_else(Vec::new, products::entry_steps)),
        restart: steps(spec.map_or_else(Vec::new, |spec| products::restart_steps(product, spec))),
        restart_hint: if spec.is_some_and(|spec| {
            spec.post_flash == gulikit_core::identity::PostFlashBehavior::VendorControlOnly
        }) {
            "The vendor dock updater polls the version automatically over USB EP0."
        } else {
            match access {
                DeviceAccess::Automatic => "The updater then reads the new version automatically.",
                DeviceAccess::OnRequest => "Then choose Check version.",
            }
        }
        .into(),
        usb_status: browser.usb_status(product).into(),
        // The verified product's note is about flashing coverage, which its badge states.
        remarks: product
            .notes
            .filter(|_| !verified)
            .unwrap_or_default()
            .into(),
        components: model(product.components.iter().map(|spec| ComponentGuide {
            title: products::component_title(&spec.component).into(),
            steps: steps(products::entry_steps(spec)),
            volume: spec.expected_volume_label.unwrap_or_default().into(),
            // The updater performs copy steps itself for the verified product,
            // while still surfacing any documented post-update calibration combo.
            notes: products::component_notes(product, spec).into(),
        })),
        usb: model(product.usb_evidence.iter().map(|pattern| UsbPattern {
            id: slint::format!("{}", pattern.usb),
            mode: products::usb_mode_title(&pattern.mode).into(),
            note: pattern.note.into(),
        })),
    }
}
