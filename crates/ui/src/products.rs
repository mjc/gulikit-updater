//! Product-level presentation of the shared device catalog: names, update-mode steps,
//! browsing filters and read-only USB identification results. Nothing here opens a device.
use gulikit_core::{
    identity::{
        CatalogEntry, ComponentSpec, ConnectionMode, DeviceCatalog, DeviceIdentification,
        IdentificationReport, PostFlashBehavior, ProductCategory,
    },
    package::Component,
    profile::ComponentKind,
};

/// A catalog product selected in the updater.
pub type Product = &'static CatalogEntry;

/// The KK3 Max, the only product whose flashing has been verified on hardware.
///
/// # Panics
/// Panics if the built-in catalog has no `ns39` entry.
#[must_use]
pub fn kk3_max() -> Product {
    DeviceCatalog::shared()
        .get("ns39")
        .expect("the built-in catalog lists the KK3 Max")
}

/// Whether flashing this product has been verified on physical hardware.
#[must_use]
pub const fn is_hardware_verified(product: Product) -> bool {
    product.flash_support.is_supported()
}

/// Catalog name without the brand prefix and trailing model code.
#[must_use]
pub fn short_name(product: Product) -> &'static str {
    let name = product.display_name;
    let name = name.strip_prefix("GuliKit ").unwrap_or(name);
    name.split_once(" (").map_or(name, |(name, _)| name)
}

#[must_use]
pub const fn category_name(category: ProductCategory) -> &'static str {
    match category {
        ProductCategory::Controller => "Controller",
        ProductCategory::Adapter => "Adapter",
        ProductCategory::Dock => "Dock",
    }
}

/// Updater slot used for a catalog component. Adapters, receivers and docks have a
/// single firmware image, which occupies the main slot.
#[must_use]
pub const fn component_slot(kind: &ComponentKind) -> Component {
    match kind {
        ComponentKind::Bluetooth => Component::Bluetooth,
        ComponentKind::Main | ComponentKind::Other(_) => Component::Main,
    }
}

#[must_use]
pub fn component_spec(product: Product, component: Component) -> Option<&'static ComponentSpec> {
    product
        .components
        .iter()
        .find(|spec| component_slot(&spec.component) == component)
}

/// First documented component of a product; every catalog entry lists at least one.
#[must_use]
pub fn first_component(product: Product) -> Component {
    product
        .components
        .first()
        .map_or(Component::Main, |spec| component_slot(&spec.component))
}

/// Display name of a component, such as `Main firmware` or `Receiver firmware`.
#[must_use]
pub fn component_title(kind: &ComponentKind) -> String {
    match kind {
        ComponentKind::Main => "Main firmware".into(),
        ComponentKind::Bluetooth => "Bluetooth firmware".into(),
        ComponentKind::Other(role) => format!("{} firmware", sentence_case(role)),
    }
}

fn sentence_case(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// Physical control or action shown beside an update-mode step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepIcon {
    Power,
    Cable,
    Apg,
    Gear,
    ButtonA,
    ButtonHome,
    SideButton,
}

/// One ordered update-mode step taken from the catalog's vendor instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub icon: StepIcon,
    /// Second control when two buttons are pressed together.
    pub second_icon: Option<StepIcon>,
    pub text: String,
}

impl Step {
    fn parse(clause: &str) -> Self {
        let lower = clause.to_ascii_lowercase();
        let buttons = [
            ("apg", StepIcon::Apg),
            ("(gear)", StepIcon::Gear),
            ("side button", StepIcon::SideButton),
            ("press a", StepIcon::ButtonA),
            ("+ a", StepIcon::ButtonA),
            ("press home", StepIcon::ButtonHome),
        ];
        let mut icons = buttons
            .iter()
            .filter(|(phrase, _)| lower.contains(phrase))
            .map(|(_, icon)| *icon);
        let fallback = if lower.contains("cable") || lower.contains("usb") {
            StepIcon::Cable
        } else {
            StepIcon::Power
        };
        Self {
            icon: icons.next().unwrap_or(fallback),
            second_icon: icons.next(),
            // The button artwork already shows what the vendor's parentheses describe.
            text: sentence_case(
                &clause
                    .replace(" (overlapping squares)", "")
                    .replace(" (gear)", ""),
            ),
        }
    }
}

/// Split a component's vendor entry instructions into ordered steps.
#[must_use]
pub fn entry_steps(spec: &ComponentSpec) -> Vec<Step> {
    spec.entry_instructions
        .trim_end_matches('.')
        .split(", ")
        .flat_map(|clause| clause.split(" and press "))
        .enumerate()
        .map(|(index, clause)| {
            let clause = clause
                .strip_prefix("then ")
                .or_else(|| clause.strip_prefix("and "))
                .unwrap_or(clause);
            // `split` consumed the verb of a trailing "and press X".
            if index > 0 && matches!(clause, "A" | "Home") {
                Step::parse(&format!("press {clause}"))
            } else {
                Step::parse(clause)
            }
        })
        .collect()
}

/// Steps after a transfer, driven directly by [`ComponentSpec::post_flash`].
#[must_use]
pub fn restart_steps(product: Product, spec: &ComponentSpec) -> Vec<Step> {
    match spec.post_flash {
        PostFlashBehavior::NormalBootBeforeVerify => {
            let normal_start = match product.category {
                ProductCategory::Controller => {
                    "Turn it on normally once, on USB power if the battery is low"
                }
                ProductCategory::Adapter | ProductCategory::Dock => {
                    "Unplug the device, then connect it normally once"
                }
            };
            std::iter::once(Step {
                icon: StepIcon::Power,
                second_icon: None,
                text: normal_start.into(),
            })
            .chain(entry_steps(spec))
            .collect()
        }
        PostFlashBehavior::AutoDisconnectOnly => std::iter::once(Step {
            icon: StepIcon::Power,
            second_icon: None,
            text: "Wait for the device to disconnect or reboot automatically".into(),
        })
        .chain(entry_steps(spec))
        .collect(),
        PostFlashBehavior::PowerCycleAndReenter => std::iter::once(Step {
            icon: StepIcon::Power,
            second_icon: None,
            text: "Power the controller off and turn it on normally, then power it off again"
                .into(),
        })
        .chain(entry_steps(spec))
        .collect(),
        PostFlashBehavior::VendorControlOnly => vec![Step {
            icon: StepIcon::Cable,
            second_icon: None,
            text: "Keep the rear AC ADAPTER USB-C cable connected while the dock restarts over USB EP0 control transfers and polls its version automatically".into(),
        }],
    }
}

/// Device guide and post-update notes for a component, including calibration guidance.
#[must_use]
pub fn component_notes(product: Product, spec: &ComponentSpec) -> String {
    let base = if is_hardware_verified(product) {
        ""
    } else {
        spec.update_notes
    };
    match (base.is_empty(), spec.post_update_calibration) {
        (true, None) => String::new(),
        (false, None) => base.to_owned(),
        (true, Some(calibration)) => format!("Post-update calibration: {calibration}."),
        (false, Some(calibration)) => format!("{base} Post-update calibration: {calibration}."),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CategoryFilter {
    #[default]
    All,
    Only(ProductCategory),
}

/// How strongly USB evidence ties an attachment to a product.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Evidence {
    Identified,
    Shared,
    Conflicting,
    Unrecognized,
}

/// Read-only description of one attached device for the device list and chooser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attached {
    pub ancestor: u64,
    pub evidence: Evidence,
    pub title: String,
    pub detail: String,
    pub reason: String,
    pub candidates: Vec<Product>,
}

impl Attached {
    fn describe(identification: &DeviceIdentification) -> Self {
        let catalog = DeviceCatalog::shared();
        let mode = identification.mode().map(mode_name);
        let usb = mode.map_or_else(
            || identification.usb().to_string(),
            |mode| format!("{} · {mode}", identification.usb()),
        );
        let lookup = |ids: &[std::borrow::Cow<'static, str>]| -> Vec<Product> {
            ids.iter().filter_map(|id| catalog.get(id)).collect()
        };
        let (evidence, title, reason, candidates) = match identification {
            DeviceIdentification::Exact { product_id, .. } => {
                let candidates: Vec<Product> = catalog.get(product_id).into_iter().collect();
                let title = candidates
                    .first()
                    .map_or("GuliKit device", |product| short_name(product));
                (
                    Evidence::Identified,
                    title,
                    "The device reports this model over USB.".into(),
                    candidates,
                )
            }
            DeviceIdentification::FamilyAmbiguous {
                candidate_ids,
                reason,
                ..
            } => (
                Evidence::Shared,
                "GuliKit device",
                format!("{}.", sentence_case(reason)),
                lookup(candidate_ids),
            ),
            DeviceIdentification::Conflicting {
                candidate_ids,
                reason,
                ..
            } => (
                Evidence::Conflicting,
                "Conflicting device",
                format!("{}.", sentence_case(reason)),
                lookup(candidate_ids),
            ),
            DeviceIdentification::Unknown { .. } => (
                Evidence::Unrecognized,
                "Unrecognized device",
                "Its USB evidence matches no documented GuliKit product.".into(),
                Vec::new(),
            ),
        };
        Self {
            ancestor: identification.ancestor(),
            evidence,
            title: title.into(),
            detail: usb,
            reason,
            candidates,
        }
    }
}

const fn mode_name(mode: &ConnectionMode) -> &'static str {
    match mode {
        ConnectionMode::Runtime => "normal mode",
        ConnectionMode::UpdateMode(ComponentKind::Main) => "Main update mode",
        ConnectionMode::UpdateMode(ComponentKind::Bluetooth) => "Bluetooth update mode",
        ConnectionMode::UpdateMode(ComponentKind::Other(_)) => "update mode",
    }
}

/// Display text for a documented USB mode.
#[must_use]
pub fn usb_mode_title(mode: &ConnectionMode) -> String {
    sentence_case(mode_name(mode))
}

/// Latest read-only USB identification outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanOutcome {
    Report(IdentificationReport),
    /// This host cannot enumerate USB devices, or enumeration failed.
    Unavailable(String),
}

/// Product filters and USB identification shown in the device list. The active
/// product itself belongs to [`crate::live::LiveApp`].
#[derive(Debug, Default)]
pub struct ProductBrowser {
    filter: CategoryFilter,
    query: String,
    attached: Vec<Attached>,
    message: String,
    opened: Option<u64>,
}

impl ProductBrowser {
    pub fn set_filter(&mut self, filter: CategoryFilter) {
        self.filter = filter;
    }

    #[must_use]
    pub const fn filter(&self) -> CategoryFilter {
        self.filter
    }

    pub fn set_query(&mut self, query: &str) {
        self.query = squash(query);
    }

    /// Catalog products matching the active category and search text, in catalog order.
    pub fn visible(&self) -> impl Iterator<Item = Product> {
        DeviceCatalog::shared().entries().iter().filter(|product| {
            let in_category = match self.filter {
                CategoryFilter::All => true,
                CategoryFilter::Only(category) => product.category == category,
            };
            in_category
                && [
                    product.display_name,
                    product.model_code.unwrap_or_default(),
                    product.family,
                    product.id,
                ]
                .iter()
                .any(|field| squash(field).contains(&self.query))
        })
    }

    /// Replace the identification results. A chooser stays open only while its
    /// attachment is still present.
    pub fn accept_scan(&mut self, outcome: ScanOutcome) {
        (self.attached, self.message) = match outcome {
            ScanOutcome::Report(IdentificationReport::NoDevice) => {
                (Vec::new(), "No GuliKit device found on USB.".into())
            }
            ScanOutcome::Report(IdentificationReport::Single(found)) => {
                (vec![Attached::describe(&found)], String::new())
            }
            ScanOutcome::Report(IdentificationReport::MultipleDevices(found)) => (
                found.iter().map(Attached::describe).collect(),
                String::new(),
            ),
            ScanOutcome::Unavailable(message) => (Vec::new(), message),
        };
        if self.opened().is_none() {
            self.opened = None;
        }
    }

    #[must_use]
    pub fn attached(&self) -> &[Attached] {
        &self.attached
    }

    /// Explains an empty device list.
    #[must_use]
    pub fn message(&self) -> &str {
        if self.message.is_empty() && self.attached.is_empty() {
            "Looking for connected devices…"
        } else {
            &self.message
        }
    }

    /// Open the candidate chooser for an attached device.
    pub fn open(&mut self, ancestor: u64) -> Option<&Attached> {
        self.opened = Some(ancestor);
        self.opened()
    }

    pub fn close(&mut self) {
        self.opened = None;
    }

    #[must_use]
    pub fn opened(&self) -> Option<&Attached> {
        let ancestor = self.opened?;
        self.attached
            .iter()
            .find(|attached| attached.ancestor == ancestor)
    }

    /// Whether USB evidence identifies this exact product right now.
    #[must_use]
    pub fn is_identified(&self, product: Product) -> bool {
        self.attached.iter().any(|attached| {
            attached.evidence == Evidence::Identified && attached.candidates.contains(&product)
        })
    }

    /// One sentence relating connected hardware to `product` without overclaiming.
    #[must_use]
    pub fn usb_status(&self, product: Product) -> String {
        let related = |evidence: Evidence| {
            self.attached.iter().find(|attached| {
                attached.evidence == evidence && attached.candidates.contains(&product)
            })
        };
        if let Some(found) = related(Evidence::Identified) {
            return format!("Identified on USB as {}.", found.detail);
        }
        if let Some(found) = related(Evidence::Shared) {
            return format!(
                "A connected device ({}) could be this model. Other models use the same USB ID, so check its label.",
                found.detail
            );
        }
        if related(Evidence::Conflicting).is_some() {
            return "A connected device gives conflicting evidence for this model.".into();
        }
        "Not found on USB.".into()
    }
}

fn squash(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::{UsbSample, usb_sample};

    fn icons(id: &str, component: Component) -> Vec<StepIcon> {
        let product = DeviceCatalog::shared().get(id).unwrap();
        entry_steps(component_spec(product, component).unwrap())
            .iter()
            .flat_map(|step| std::iter::once(step.icon).chain(step.second_icon))
            .collect()
    }

    #[test]
    fn entry_steps_follow_the_catalog_buttons_in_order() {
        use StepIcon::{Apg, ButtonA, ButtonHome, Cable, Gear, Power, SideButton};
        for (id, component, expected) in [
            ("ns39", Component::Main, vec![Power, Cable, Apg, ButtonA]),
            (
                "ns39",
                Component::Bluetooth,
                vec![Power, Cable, Gear, ButtonA],
            ),
            ("ns37", Component::Bluetooth, vec![Power, Gear]),
            (
                "ns09t",
                Component::Bluetooth,
                vec![Power, Cable, Gear, ButtonA],
            ),
            ("ns68", Component::Main, vec![Power, Cable, Apg, ButtonHome]),
            (
                "ns58",
                Component::Main,
                vec![Power, Cable, Gear, ButtonHome],
            ),
            ("pc05", Component::Main, vec![SideButton]),
            ("ns35", Component::Main, vec![Cable]),
        ] {
            assert_eq!(icons(id, component), expected, "{id} {component}");
        }
    }

    #[test]
    fn every_product_has_distinct_slots_names_and_readable_steps() {
        for product in DeviceCatalog::shared().entries() {
            assert!(!short_name(product).contains("GuliKit"), "{}", product.id);
            assert!(!short_name(product).contains('('), "{}", product.id);
            let slots: Vec<_> = product
                .components
                .iter()
                .map(|spec| component_slot(&spec.component))
                .collect();
            assert_ne!(slots.len(), 0);
            assert!(slots.len() == 1 || slots[0] != slots[1], "{}", product.id);
            for spec in product.components {
                for step in entry_steps(spec)
                    .iter()
                    .chain(&restart_steps(product, spec))
                {
                    assert!(step.text.starts_with(char::is_uppercase), "{step:?}");
                }
            }
        }
    }

    #[test]
    fn filters_and_search_cover_the_whole_catalog() {
        let mut browser = ProductBrowser::default();
        let count = |browser: &ProductBrowser| browser.visible().count();
        assert_eq!(count(&browser), 22);
        for (category, expected) in [
            (ProductCategory::Controller, 18),
            (ProductCategory::Adapter, 3),
            (ProductCategory::Dock, 1),
        ] {
            browser.set_filter(CategoryFilter::Only(category));
            assert_eq!(count(&browser), expected);
            assert!(browser.visible().all(|p| p.category == category));
        }
        browser.set_filter(CategoryFilter::All);
        for product in DeviceCatalog::shared().entries() {
            browser.set_query(short_name(product));
            assert!(browser.visible().any(|p| p == product), "{}", product.id);
        }
        browser.set_query("ns-39");
        assert_eq!(
            browser.visible().map(|p| p.id).collect::<Vec<_>>(),
            ["ns39"]
        );
        browser.set_query("dualsense");
        assert_eq!(count(&browser), 0);
    }

    #[test]
    fn shared_usb_ids_never_identify_a_product() {
        let mut browser = ProductBrowser::default();
        browser.accept_scan(ScanOutcome::Report(usb_sample(UsbSample::SharedId)));
        let [attached] = browser.attached() else {
            panic!("one attachment");
        };
        assert_eq!(attached.evidence, Evidence::Shared);
        assert!(attached.candidates.len() > 1);
        assert!(!browser.is_identified(kk3_max()));
        assert!(browser.usb_status(kk3_max()).contains("could be"));

        browser.accept_scan(ScanOutcome::Report(usb_sample(UsbSample::Identified)));
        let kk3_pro = DeviceCatalog::shared().get("ns38").unwrap();
        assert!(browser.is_identified(kk3_pro));
        assert!(!browser.is_identified(kk3_max()));
    }

    #[test]
    fn chooser_closes_when_its_device_is_unplugged() {
        let mut browser = ProductBrowser::default();
        browser.accept_scan(ScanOutcome::Report(usb_sample(UsbSample::TwoDevices)));
        assert_eq!(browser.attached().len(), 2);
        let ancestor = browser.attached()[1].ancestor;
        assert!(browser.open(ancestor).is_some());
        browser.accept_scan(ScanOutcome::Report(IdentificationReport::NoDevice));
        assert!(browser.opened().is_none());
        assert_ne!(browser.message(), "");
        browser.accept_scan(ScanOutcome::Report(usb_sample(UsbSample::TwoDevices)));
        assert!(browser.opened().is_none(), "a replug needs a new choice");
    }

    #[test]
    fn restart_steps_and_calibration_notes_follow_component_spec() {
        let catalog = DeviceCatalog::shared();

        let ns39_main = catalog.get("ns39").unwrap();
        let ns39_main_spec = component_spec(ns39_main, Component::Main).unwrap();
        let steps = restart_steps(ns39_main, ns39_main_spec);
        assert!(steps[0].text.contains("normally once"));
        assert!(
            component_notes(ns39_main, ns39_main_spec)
                .contains("L + R + D-pad Left + A for 6 seconds")
        );

        let es = catalog.get("es").unwrap();
        let es_spec = component_spec(es, Component::Main).unwrap();
        assert!(component_notes(es, es_spec).contains("L + R + D-pad Left + B for 6 seconds"));

        for id in ["pc05", "kingkong-2"] {
            let product = catalog.get(id).unwrap();
            let spec = component_spec(product, Component::Main).unwrap();
            let steps = restart_steps(product, spec);
            assert!(steps[0].text.contains("automatically"), "{id}: {steps:?}");
            assert!(!steps[0].text.contains("normally once"), "{id}: {steps:?}");
        }

        let ns68 = catalog.get("ns68").unwrap();
        let ns68_bt = component_spec(ns68, Component::Bluetooth).unwrap();
        let bt_steps = restart_steps(ns68, ns68_bt);
        assert!(bt_steps[0].text.contains("automatically"));
        assert!(!bt_steps[0].text.contains("normally once"));

        let ns39_bt = component_spec(ns39_main, Component::Bluetooth).unwrap();
        let scsi_steps = restart_steps(ns39_main, ns39_bt);
        assert!(scsi_steps[0].text.contains("power it off again"));

        let ns35 = catalog.get("ns35").unwrap();
        let ns35_spec = component_spec(ns35, Component::Main).unwrap();
        let dock_steps = restart_steps(ns35, ns35_spec);
        assert_eq!(dock_steps.len(), 1);
        assert!(dock_steps[0].text.contains("EP0"));
        assert!(dock_steps[0].text.contains("automatically"));
    }
}
