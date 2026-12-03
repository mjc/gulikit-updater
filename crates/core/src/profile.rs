//! Typed device profile contracts, capability declarations, and compatibility evaluation.

use crate::package::{Component, Model};
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, fmt};

/// Whether a profile is backed by production support or exists only as a fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportLevel {
    /// Verified production profile supported for real hardware operations.
    Production,
    /// Test or protocol-extension fixture only; never confers production support.
    FixtureOnly,
}

impl SupportLevel {
    /// Return `true` only when this profile is supported for production use.
    #[must_use]
    pub const fn is_production(self) -> bool {
        match self {
            Self::Production => true,
            Self::FixtureOnly => false,
        }
    }
}

/// Policy controlling whether fixture-only profiles may participate in evaluation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportPolicy {
    /// Permit only [`SupportLevel::Production`] profiles.
    #[default]
    ProductionOnly,
    /// Permit [`SupportLevel::FixtureOnly`] profiles for non-production test harnesses.
    AllowFixtures,
}

impl SupportPolicy {
    const fn allows(self, level: SupportLevel) -> bool {
        match (self, level) {
            (Self::ProductionOnly, SupportLevel::Production) | (Self::AllowFixtures, _) => true,
            (Self::ProductionOnly, SupportLevel::FixtureOnly) => false,
        }
    }
}

/// Product generation identifier declared by or observed for a device family.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ProductGeneration(pub Cow<'static, str>);

impl ProductGeneration {
    /// Construct a static product generation identifier.
    #[must_use]
    pub const fn new(label: &'static str) -> Self {
        Self(Cow::Borrowed(label))
    }

    /// Borrow the generation identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProductGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Hardware revision identifier used when support depends on a board or PCB revision.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HardwareRevision(pub Cow<'static, str>);

impl HardwareRevision {
    /// Construct a static hardware revision identifier.
    #[must_use]
    pub const fn new(label: &'static str) -> Self {
        Self(Cow::Borrowed(label))
    }

    /// Borrow the revision identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HardwareRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// USB vendor and product identifier pair observed in a device update mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UsbId {
    pub vendor: u16,
    pub product: u16,
}

impl UsbId {
    /// Construct a USB vendor/product identifier pair.
    #[must_use]
    pub const fn new(vendor: u16, product: u16) -> Self {
        Self { vendor, product }
    }
}

impl fmt::Display for UsbId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04x}:{:04x}", self.vendor, self.product)
    }
}

/// Updateable component role declared by a device profile.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComponentKind {
    Main,
    Bluetooth,
    Other(Cow<'static, str>),
}

impl ComponentKind {
    /// Map standard NS39 components back to [`Component`]; extension roles return `None`.
    #[must_use]
    pub const fn as_standard_component(&self) -> Option<Component> {
        match self {
            Self::Main => Some(Component::Main),
            Self::Bluetooth => Some(Component::Bluetooth),
            Self::Other(_) => None,
        }
    }
}

impl From<Component> for ComponentKind {
    fn from(component: Component) -> Self {
        match component {
            Component::Main => Self::Main,
            Component::Bluetooth => Self::Bluetooth,
        }
    }
}

impl fmt::Display for ComponentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Main => f.write_str("main"),
            Self::Bluetooth => f.write_str("bluetooth"),
            Self::Other(name) => f.write_str(name),
        }
    }
}

/// Protocol or transport boundary used by a component in update mode.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportKind {
    /// Mass-storage volume update (e.g. NS39 Main `34d3:1100`).
    MainVolume,
    /// Vendor SCSI BOT commands F0/F1/F2 (e.g. NS39 Bluetooth `8087:1024`).
    VendorScsiBot,
    /// Extension protocol identifier for non-NS39 device families or fixtures.
    Extension(Cow<'static, str>),
}

/// How a component exposes its installed firmware version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadbackCapability {
    /// Verified ASCII/text version file on an update-mode volume.
    VerifiedText,
    /// Vendor SCSI 0xF1 20-byte signed version readback.
    VendorScsiF1,
    /// Version readback is available only after restarting out of update mode.
    PostRestartOnly,
    /// Device exposes no numeric version readback.
    None,
}

impl ReadbackCapability {
    /// Whether a pre-write numeric version readback can be performed in update mode.
    #[must_use]
    pub const fn supports_prewrite_numeric_readback(self) -> bool {
        match self {
            Self::VerifiedText | Self::VendorScsiF1 => true,
            Self::PostRestartOnly | Self::None => false,
        }
    }

    /// Whether any version readback is available after restart.
    #[must_use]
    pub const fn supports_post_restart_readback(self) -> bool {
        match self {
            Self::VerifiedText | Self::VendorScsiF1 | Self::PostRestartOnly => true,
            Self::None => false,
        }
    }
}

/// Operational or host prerequisite required before an update or verification step.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Prerequisite {
    /// Turn the controller on normally once after a Main firmware update.
    NormalBootAfterMain,
    /// Complete or confirm device calibration.
    Calibration,
    /// Enter the component's own separate update mode.
    SeparateUpdateMode,
    /// Host capability, driver, or authorization requirement.
    Host(Cow<'static, str>),
    /// Device-specific prerequisite key.
    Custom(Cow<'static, str>),
}

impl Prerequisite {
    /// Short operator-facing summary of what satisfies this prerequisite.
    #[must_use]
    pub fn summary(&self) -> Cow<'static, str> {
        match self {
            Self::NormalBootAfterMain => {
                Cow::Borrowed("Boot the device normally once after updating Main firmware")
            }
            Self::Calibration => Cow::Borrowed("Complete controller calibration"),
            Self::SeparateUpdateMode => Cow::Borrowed("Enter the component's separate update mode"),
            Self::Host(requirement) => Cow::Owned(format!("Host prerequisite: {requirement}")),
            Self::Custom(name) => Cow::Owned(format!("Device prerequisite: {name}")),
        }
    }
}

/// Capability and prerequisite contract for one updateable component on a profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentCapability {
    pub component: ComponentKind,
    pub transport: TransportKind,
    pub update_mode_usb: Option<UsbId>,
    pub update_mode_entry: Option<Cow<'static, str>>,
    pub readback: ReadbackCapability,
    pub requires_explicit_confirmation: bool,
    pub prerequisites: Vec<Prerequisite>,
    pub post_update_prerequisites: Vec<Prerequisite>,
}

/// Per-revision support rule when a device family gates compatibility by hardware revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevisionRule {
    pub revision: HardwareRevision,
    pub supported: bool,
    pub extra_prerequisites: Vec<Prerequisite>,
}

/// Complete device profile describing model identity, revisions, components, and support level.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
    pub id: Cow<'static, str>,
    pub display_name: Cow<'static, str>,
    pub family: Cow<'static, str>,
    pub production_model: Option<Model>,
    pub support_level: SupportLevel,
    pub supported_generations: Vec<ProductGeneration>,
    pub requires_generation: bool,
    pub revision_rules: Vec<RevisionRule>,
    pub prerequisites: Vec<Prerequisite>,
    pub components: Vec<ComponentCapability>,
}

impl DeviceProfile {
    /// Look up the declared capability for `kind`.
    #[must_use]
    pub fn component(&self, kind: &ComponentKind) -> Option<&ComponentCapability> {
        self.components.iter().find(|cap| &cap.component == kind)
    }

    /// Whether `usb` matches this profile for `component`, or any component when `None`.
    #[must_use]
    pub fn matches_usb(&self, usb: UsbId, component: Option<&ComponentKind>) -> bool {
        match component {
            Some(kind) => self
                .component(kind)
                .is_some_and(|cap| cap.update_mode_usb == Some(usb)),
            None => self
                .components
                .iter()
                .any(|cap| cap.update_mode_usb == Some(usb)),
        }
    }

    /// Whether matching `usb` still requires explicit user/operator model attestation.
    #[must_use]
    pub fn requires_explicit_confirmation_for(
        &self,
        usb: UsbId,
        component: Option<&ComponentKind>,
    ) -> bool {
        match component {
            Some(kind) => self
                .component(kind)
                .is_some_and(|cap| cap.requires_explicit_confirmation),
            None => self
                .components
                .iter()
                .filter(|cap| cap.update_mode_usb == Some(usb))
                .any(|cap| cap.requires_explicit_confirmation),
        }
    }
}

/// Built-in production profile for the KK3 Max (`NS39`) controller.
#[must_use]
pub fn ns39_profile() -> DeviceProfile {
    DeviceProfile {
        id: Cow::Borrowed("ns39"),
        display_name: Cow::Borrowed("GuliKit KK3 Max (NS39)"),
        family: Cow::Borrowed("kk3"),
        production_model: Some(Model::Kk3Max),
        support_level: SupportLevel::Production,
        supported_generations: vec![ProductGeneration::new("kk3-max")],
        requires_generation: false,
        revision_rules: Vec::new(),
        prerequisites: vec![Prerequisite::Host(Cow::Borrowed("native-update-adapter"))],
        components: vec![
            ComponentCapability {
                component: ComponentKind::Main,
                transport: TransportKind::MainVolume,
                update_mode_usb: Some(UsbId::new(0x34d3, 0x1100)),
                update_mode_entry: Some(Cow::Borrowed(
                    "Hold APG (overlapping squares) and press A",
                )),
                readback: ReadbackCapability::VerifiedText,
                requires_explicit_confirmation: true,
                prerequisites: vec![Prerequisite::SeparateUpdateMode],
                post_update_prerequisites: vec![Prerequisite::NormalBootAfterMain],
            },
            ComponentCapability {
                component: ComponentKind::Bluetooth,
                transport: TransportKind::VendorScsiBot,
                update_mode_usb: Some(UsbId::new(0x8087, 0x1024)),
                update_mode_entry: Some(Cow::Borrowed("Hold Gear/Set first and press A")),
                readback: ReadbackCapability::VendorScsiF1,
                requires_explicit_confirmation: true,
                prerequisites: vec![Prerequisite::SeparateUpdateMode],
                post_update_prerequisites: vec![Prerequisite::NormalBootAfterMain],
            },
        ],
    }
}

/// Observation inputs used to resolve device identity against registered profiles.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityObservation {
    pub usb: Option<UsbId>,
    pub component: Option<ComponentKind>,
    pub attested_profile_id: Option<Cow<'static, str>>,
    pub conflicting_evidence: bool,
    pub product_generation: Option<ProductGeneration>,
    pub hardware_revision: Option<HardwareRevision>,
}

/// Outcome of matching observed hardware/attestation evidence against a [`ProfileRegistry`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityMatch {
    /// Attachment and explicit attestation identify one profile unambiguously.
    Exact { profile_id: Cow<'static, str> },
    /// Observed evidence matches multiple models or requires disambiguation within a family.
    FamilyAmbiguous {
        family: Cow<'static, str>,
        candidate_profile_ids: Vec<Cow<'static, str>>,
    },
    /// Observed evidence conflicts across profiles, components, or USB modes.
    Conflicting { reason: Cow<'static, str> },
    /// Observed evidence matches no known profile permitted by the active policy.
    Unknown,
}

/// Compatibility evaluation result for a resolved device and target component.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Compatibility {
    /// Device, revision, support policy, and prerequisites all allow the operation.
    Supported,
    /// One or more required prerequisites are not yet satisfied.
    PrerequisiteMissing(Vec<Prerequisite>),
    /// Product generation or hardware revision is unsupported or unrecognized.
    UnsupportedRevision(Cow<'static, str>),
    /// Identity is unknown, ambiguous, conflicting, or excluded by support policy.
    UnsupportedDevice(Cow<'static, str>),
}

/// Inputs required to evaluate [`Compatibility`] for one target component.
#[derive(Clone, Debug)]
pub struct CompatibilityRequest<'a> {
    pub identity: &'a IdentityMatch,
    pub component: &'a ComponentKind,
    pub product_generation: Option<&'a ProductGeneration>,
    pub hardware_revision: Option<&'a HardwareRevision>,
    pub satisfied_prerequisites: &'a [Prerequisite],
    pub policy: SupportPolicy,
}

/// Validation failure returned when registering a malformed or duplicate [`DeviceProfile`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    #[error("device profile id must not be empty")]
    EmptyId,
    #[error("device profile family must not be empty")]
    EmptyFamily,
    #[error("duplicate device profile id '{0}'")]
    DuplicateId(Cow<'static, str>),
}

/// Reusable registry of known device profiles with production-gated identification and evaluation.
///
/// ```
/// use gulikit_core::profile::{
///     Compatibility, CompatibilityRequest, ComponentKind, IdentityMatch,
///     IdentityObservation, Prerequisite, ProfileRegistry, SupportPolicy, UsbId,
/// };
/// use std::borrow::Cow;
///
/// let registry = ProfileRegistry::production();
/// let identity = registry.identify_production(&IdentityObservation {
///     usb: Some(UsbId::new(0x34d3, 0x1100)),
///     component: Some(ComponentKind::Main),
///     attested_profile_id: Some(Cow::Borrowed("ns39")),
///     ..IdentityObservation::default()
/// });
/// assert_eq!(identity, IdentityMatch::Exact { profile_id: Cow::Borrowed("ns39") });
/// let compat = registry.evaluate_production(&CompatibilityRequest {
///     identity: &identity,
///     component: &ComponentKind::Main,
///     product_generation: None,
///     hardware_revision: None,
///     satisfied_prerequisites: &[
///         Prerequisite::Host(Cow::Borrowed("native-update-adapter")),
///         Prerequisite::SeparateUpdateMode,
///     ],
///     policy: SupportPolicy::ProductionOnly,
/// });
/// assert_eq!(compat, Compatibility::Supported);
/// ```
#[derive(Clone, Debug, Default)]
pub struct ProfileRegistry {
    profiles: Vec<DeviceProfile>,
}

impl ProfileRegistry {
    /// Create an empty registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            profiles: Vec::new(),
        }
    }

    /// Create a registry pre-populated with all production-supported profiles (`NS39`).
    #[must_use]
    pub fn production() -> Self {
        Self {
            profiles: vec![ns39_profile()],
        }
    }

    /// Register an additional profile (such as a test-only `FixtureOnly` device).
    ///
    /// # Errors
    ///
    /// Rejects empty identifiers/families or duplicate profile IDs.
    pub fn register(&mut self, profile: DeviceProfile) -> Result<(), ProfileError> {
        if profile.id.is_empty() {
            return Err(ProfileError::EmptyId);
        }
        if profile.family.is_empty() {
            return Err(ProfileError::EmptyFamily);
        }
        if self
            .profiles
            .iter()
            .any(|existing| existing.id == profile.id)
        {
            return Err(ProfileError::DuplicateId(profile.id));
        }
        self.profiles.push(profile);
        Ok(())
    }

    /// Look up any registered profile by identifier.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&DeviceProfile> {
        self.profiles.iter().find(|profile| profile.id == id)
    }

    /// Return all registered profiles, including any `FixtureOnly` entries.
    #[must_use]
    pub fn all(&self) -> &[DeviceProfile] {
        &self.profiles
    }

    /// Iterate strictly over [`SupportLevel::Production`] profiles.
    pub fn production_profiles(&self) -> impl Iterator<Item = &DeviceProfile> {
        self.profiles
            .iter()
            .filter(|profile| profile.support_level.is_production())
    }

    /// Iterate over all profiles belonging to `family`.
    pub fn by_family<'a>(&'a self, family: &'a str) -> impl Iterator<Item = &'a DeviceProfile> {
        self.profiles
            .iter()
            .filter(move |profile| profile.family == family)
    }

    /// Identify a device using only [`SupportLevel::Production`] profiles.
    #[must_use]
    pub fn identify_production(&self, observation: &IdentityObservation) -> IdentityMatch {
        self.identify(observation, SupportPolicy::ProductionOnly)
    }

    /// Identify a device against registered profiles permitted by `policy`.
    #[must_use]
    pub fn identify(
        &self,
        observation: &IdentityObservation,
        policy: SupportPolicy,
    ) -> IdentityMatch {
        if observation.conflicting_evidence {
            return IdentityMatch::Conflicting {
                reason: Cow::Borrowed("conflicting device identity evidence observed"),
            };
        }

        let eligible: Vec<&DeviceProfile> = self
            .profiles
            .iter()
            .filter(|profile| policy.allows(profile.support_level))
            .collect();

        if let Some(attested_id) = observation.attested_profile_id.as_ref() {
            return identify_attested(&eligible, attested_id, observation);
        }

        let Some(usb) = observation.usb else {
            return IdentityMatch::Unknown;
        };

        let matching: Vec<&DeviceProfile> = eligible
            .iter()
            .copied()
            .filter(|profile| profile.matches_usb(usb, observation.component.as_ref()))
            .collect();

        if matching.is_empty() {
            if observation.component.is_some()
                && eligible
                    .iter()
                    .any(|profile| profile.matches_usb(usb, None))
            {
                return IdentityMatch::Conflicting {
                    reason: Cow::Owned(format!(
                        "USB ID {usb} belongs to a different component update mode"
                    )),
                };
            }
            return IdentityMatch::Unknown;
        }

        if let [single] = matching.as_slice() {
            if single.requires_explicit_confirmation_for(usb, observation.component.as_ref()) {
                return IdentityMatch::FamilyAmbiguous {
                    family: single.family.clone(),
                    candidate_profile_ids: vec![single.id.clone()],
                };
            }
            return IdentityMatch::Exact {
                profile_id: single.id.clone(),
            };
        }

        let first_family = &matching[0].family;
        if matching
            .iter()
            .all(|profile| &profile.family == first_family)
        {
            IdentityMatch::FamilyAmbiguous {
                family: first_family.clone(),
                candidate_profile_ids: matching.iter().map(|profile| profile.id.clone()).collect(),
            }
        } else {
            IdentityMatch::Conflicting {
                reason: Cow::Owned(format!("USB ID {usb} matches multiple device families")),
            }
        }
    }

    /// Evaluate compatibility strictly under [`SupportPolicy::ProductionOnly`].
    ///
    /// Fixture-only profiles are always refused with [`Compatibility::UnsupportedDevice`].
    #[must_use]
    pub fn evaluate_production(&self, request: &CompatibilityRequest<'_>) -> Compatibility {
        let enforced = CompatibilityRequest {
            policy: SupportPolicy::ProductionOnly,
            ..*request
        };
        self.evaluate(&enforced)
    }

    /// Evaluate compatibility for `request`, respecting `request.policy`.
    #[must_use]
    pub fn evaluate(&self, request: &CompatibilityRequest<'_>) -> Compatibility {
        let profile_id = match request.identity {
            IdentityMatch::Exact { profile_id } => profile_id.as_ref(),
            IdentityMatch::FamilyAmbiguous { family, .. } => {
                return Compatibility::UnsupportedDevice(Cow::Owned(format!(
                    "ambiguous identity in family '{family}'; explicit model selection required"
                )));
            }
            IdentityMatch::Conflicting { reason } => {
                return Compatibility::UnsupportedDevice(reason.clone());
            }
            IdentityMatch::Unknown => {
                return Compatibility::UnsupportedDevice(Cow::Borrowed(
                    "device identity is unknown",
                ));
            }
        };

        let Some(profile) = self.get(profile_id) else {
            return Compatibility::UnsupportedDevice(Cow::Owned(format!(
                "profile '{profile_id}' is not registered"
            )));
        };

        if !request.policy.allows(profile.support_level) {
            return Compatibility::UnsupportedDevice(Cow::Owned(format!(
                "profile '{}' is fixture-only and not supported for production use",
                profile.id
            )));
        }

        let Some(capability) = profile.component(request.component) else {
            return Compatibility::UnsupportedDevice(Cow::Owned(format!(
                "component '{}' is not supported by '{}'",
                request.component, profile.id
            )));
        };

        check_revision_and_prerequisites(
            profile,
            capability,
            request.product_generation,
            request.hardware_revision,
            request.satisfied_prerequisites,
        )
    }
}

fn identify_attested(
    eligible: &[&DeviceProfile],
    attested_id: &str,
    observation: &IdentityObservation,
) -> IdentityMatch {
    let Some(profile) = eligible
        .iter()
        .copied()
        .find(|profile| profile.id == attested_id)
    else {
        return IdentityMatch::Unknown;
    };

    if let Some(component) = observation.component.as_ref()
        && profile.component(component).is_none()
    {
        return IdentityMatch::Conflicting {
            reason: Cow::Owned(format!(
                "component '{component}' is not declared for '{}'",
                profile.id
            )),
        };
    }

    if let Some(usb) = observation.usb
        && !profile.matches_usb(usb, observation.component.as_ref())
    {
        return IdentityMatch::Conflicting {
            reason: Cow::Owned(format!(
                "USB ID {usb} conflicts with attested profile '{}'",
                profile.id
            )),
        };
    }

    IdentityMatch::Exact {
        profile_id: profile.id.clone(),
    }
}

fn check_revision_and_prerequisites(
    profile: &DeviceProfile,
    capability: &ComponentCapability,
    product_generation: Option<&ProductGeneration>,
    hardware_revision: Option<&HardwareRevision>,
    satisfied_prerequisites: &[Prerequisite],
) -> Compatibility {
    if !profile.supported_generations.is_empty() {
        match product_generation {
            Some(generation) => {
                if !profile.supported_generations.contains(generation) {
                    return Compatibility::UnsupportedRevision(Cow::Owned(format!(
                        "product generation '{generation}' is not supported by '{}'",
                        profile.id
                    )));
                }
            }
            None if profile.requires_generation => {
                return Compatibility::UnsupportedRevision(Cow::Owned(format!(
                    "product generation is required for '{}'",
                    profile.id
                )));
            }
            None => {}
        }
    }

    let mut required = Vec::new();
    for item in &profile.prerequisites {
        push_unique(&mut required, item.clone());
    }
    for item in &capability.prerequisites {
        push_unique(&mut required, item.clone());
    }

    if !profile.revision_rules.is_empty() {
        let Some(revision) = hardware_revision else {
            return Compatibility::UnsupportedRevision(Cow::Owned(format!(
                "hardware revision is required for '{}'",
                profile.id
            )));
        };
        let Some(rule) = profile
            .revision_rules
            .iter()
            .find(|rule| &rule.revision == revision)
        else {
            return Compatibility::UnsupportedRevision(Cow::Owned(format!(
                "hardware revision '{revision}' is unrecognized for '{}'",
                profile.id
            )));
        };
        if !rule.supported {
            return Compatibility::UnsupportedRevision(Cow::Owned(format!(
                "hardware revision '{revision}' is not supported by '{}'",
                profile.id
            )));
        }
        for item in &rule.extra_prerequisites {
            push_unique(&mut required, item.clone());
        }
    }

    let missing: Vec<Prerequisite> = required
        .into_iter()
        .filter(|item| !satisfied_prerequisites.contains(item))
        .collect();
    if missing.is_empty() {
        Compatibility::Supported
    } else {
        Compatibility::PrerequisiteMissing(missing)
    }
}

fn push_unique<T: PartialEq>(items: &mut Vec<T>, candidate: T) {
    if !items.contains(&candidate) {
        items.push(candidate);
    }
}
