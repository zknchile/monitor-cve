use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum System {
    WindowsServer,
    Windows11,
    Windows10,
    Ubuntu,
    Debian,
    RedHat,
    Fedora,
    Rocky,
    Alma,
    Amazon,
    Suse,
    Oracle,
    LinuxKernel,
    MacOs,
    FreeBsd,
    DotNet,
    Iis,
}

impl System {
    pub const ALL: [Self; 17] = [
        Self::WindowsServer,
        Self::Windows11,
        Self::Windows10,
        Self::DotNet,
        Self::Iis,
        Self::Ubuntu,
        Self::Debian,
        Self::RedHat,
        Self::Fedora,
        Self::Rocky,
        Self::Alma,
        Self::Amazon,
        Self::Suse,
        Self::Oracle,
        Self::LinuxKernel,
        Self::MacOs,
        Self::FreeBsd,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::WindowsServer => "Windows Server",
            Self::Windows11 => "Windows 11",
            Self::Windows10 => "Windows 10",
            Self::Ubuntu => "Ubuntu",
            Self::Debian => "Debian",
            Self::RedHat => "Red Hat Enterprise Linux",
            Self::Fedora => "Fedora",
            Self::Rocky => "Rocky Linux",
            Self::Alma => "AlmaLinux",
            Self::Amazon => "Amazon Linux",
            Self::Suse => "SUSE Linux Enterprise",
            Self::Oracle => "Oracle Linux",
            Self::LinuxKernel => "Kernel de Linux",
            Self::MacOs => "macOS",
            Self::FreeBsd => "FreeBSD",
            Self::DotNet => ".NET (Framework y ASP.NET)",
            Self::Iis => "Microsoft IIS",
        }
    }

    pub fn from_cpe(criteria: &str) -> Option<Self> {
        let mut fields = criteria.strip_prefix("cpe:2.3:")?.split(':');
        let part = fields.next()?;
        let vendor = fields.next()?;
        let product = fields.next()?;

        // The NVD also catalogs some distribution products under the application part.
        match (part, vendor, product) {
            ("o", "microsoft", "windows_server") => Some(Self::WindowsServer),
            ("o", "microsoft", product) if product.starts_with("windows_server_") => {
                Some(Self::WindowsServer)
            }
            ("o", "microsoft", "windows_11") => Some(Self::Windows11),
            ("o", "microsoft", "windows_10") => Some(Self::Windows10),
            (
                "a",
                "microsoft",
                ".net" | ".net_core" | ".net_framework" | "asp.net" | "asp.net_core",
            ) => Some(Self::DotNet),
            (
                "a",
                "microsoft",
                "iis" | "internet_information_server" | "internet_information_services",
            ) => Some(Self::Iis),
            ("o" | "a", "canonical", "ubuntu_linux") => Some(Self::Ubuntu),
            ("o" | "a", "debian", "debian_linux") => Some(Self::Debian),
            ("o" | "a", "redhat", "enterprise_linux") => Some(Self::RedHat),
            ("o" | "a", "redhat", product) if product.starts_with("enterprise_linux_") => {
                Some(Self::RedHat)
            }
            ("o" | "a", "fedoraproject", "fedora") => Some(Self::Fedora),
            ("o" | "a", "rockylinux", "rocky_linux") => Some(Self::Rocky),
            ("o" | "a", "almalinux", "almalinux") => Some(Self::Alma),
            ("o" | "a", "amazon", "amazon_linux" | "linux") => Some(Self::Amazon),
            (
                "o" | "a",
                "suse" | "novell",
                "linux_enterprise_server"
                | "linux_enterprise_desktop"
                | "suse_linux_enterprise_server"
                | "suse_linux_enterprise_desktop",
            ) => Some(Self::Suse),
            ("o" | "a", "oracle", "linux") => Some(Self::Oracle),
            ("o", "linux", "linux_kernel") => Some(Self::LinuxKernel),
            ("o", "apple", "macos" | "mac_os_x") => Some(Self::MacOs),
            ("o", "freebsd", "freebsd") => Some(Self::FreeBsd),
            _ => None,
        }
    }

    pub fn from_affected_product(vendor: &str, product: &str) -> Option<Self> {
        let vendor = vendor.trim().to_ascii_lowercase();
        let product = product.trim().to_ascii_lowercase();
        let name = if vendor == "microsoft" {
            product.strip_prefix("microsoft ").unwrap_or(&product)
        } else {
            &product
        };
        match (vendor.as_str(), name) {
            ("microsoft", "windows server") => Some(Self::WindowsServer),
            ("microsoft", name) if name.starts_with("windows server ") => Some(Self::WindowsServer),
            ("microsoft", "windows 11") => Some(Self::Windows11),
            ("microsoft", name) if name.starts_with("windows 11 ") => Some(Self::Windows11),
            ("microsoft", "windows 10") => Some(Self::Windows10),
            ("microsoft", name) if name.starts_with("windows 10 ") => Some(Self::Windows10),
            ("microsoft", ".net" | "asp.net") => Some(Self::DotNet),
            ("microsoft", name) if name.starts_with(".net ") || name.starts_with("asp.net ") => {
                Some(Self::DotNet)
            }
            ("microsoft", name)
                if [
                    "iis",
                    "internet information services",
                    "internet information server",
                ]
                .iter()
                .any(|alias| {
                    name.strip_prefix("windows ")
                        .unwrap_or(name)
                        .strip_prefix(alias)
                        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(' '))
                }) =>
            {
                Some(Self::Iis)
            }
            ("canonical" | "ubuntu", "ubuntu" | "ubuntu linux") => Some(Self::Ubuntu),
            ("debian", "debian" | "debian linux" | "debian gnu/linux") => Some(Self::Debian),
            ("red hat" | "redhat", "red hat enterprise linux") => Some(Self::RedHat),
            ("red hat" | "redhat", name)
                if name
                    .strip_prefix("red hat enterprise linux ")
                    .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit())) =>
            {
                Some(Self::RedHat)
            }
            ("fedora" | "fedora project" | "fedoraproject", "fedora" | "fedora linux") => {
                Some(Self::Fedora)
            }
            ("rocky linux" | "rockylinux", "rocky linux") => Some(Self::Rocky),
            ("almalinux", "almalinux" | "almalinux os") => Some(Self::Alma),
            (
                "amazon" | "amazon web services" | "aws",
                "amazon linux" | "amazon linux 2" | "amazon linux 2023",
            ) => Some(Self::Amazon),
            ("suse", "suse linux enterprise server" | "suse linux enterprise desktop") => {
                Some(Self::Suse)
            }
            ("oracle", "oracle linux") => Some(Self::Oracle),
            ("oracle", name)
                if name
                    .strip_prefix("oracle linux ")
                    .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit())) =>
            {
                Some(Self::Oracle)
            }
            ("linux" | "linux kernel", "linux" | "linux kernel") => Some(Self::LinuxKernel),
            ("apple", "macos" | "mac os x" | "os x") => Some(Self::MacOs),
            ("freebsd" | "the freebsd project" | "freebsd project", "freebsd") => {
                Some(Self::FreeBsd)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SeverityFilter {
    All,
    Critical,
    High,
    Medium,
    Low,
    None,
    Pending,
}

impl SeverityFilter {
    pub const LEVELS: [Self; 6] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::None,
        Self::Pending,
    ];

    pub fn from_score(score: f32) -> Option<Self> {
        Self::LEVELS.into_iter().find(|level| level.matches(score))
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Todas",
            Self::Critical => "Crítica",
            Self::High => "Alta",
            Self::Medium => "Media",
            Self::Low => "Baja",
            Self::None => "CVSS 0",
            Self::Pending => "Pendiente de evaluación",
        }
    }

    pub fn matches(self, score: f32) -> bool {
        match self {
            Self::All => (0.0..=10.0).contains(&score),
            Self::Critical => (9.0..=10.0).contains(&score),
            Self::High => (7.0..9.0).contains(&score),
            Self::Medium => (4.0..7.0).contains(&score),
            Self::Low => score > 0.0 && score < 4.0,
            Self::None => score == 0.0,
            Self::Pending => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(from = "StoredSeveritySelection")]
pub struct SeveritySelection {
    levels: BTreeSet<SeverityFilter>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredSeveritySelection {
    Current { levels: BTreeSet<SeverityFilter> },
    Multiple(BTreeSet<SeverityFilter>),
    Single(SeverityFilter),
}

impl From<StoredSeveritySelection> for SeveritySelection {
    fn from(stored: StoredSeveritySelection) -> Self {
        let mut levels = match stored {
            StoredSeveritySelection::Current { levels } => return Self { levels },
            StoredSeveritySelection::Multiple(levels) => levels,
            StoredSeveritySelection::Single(level) => BTreeSet::from([level]),
        };
        if levels.contains(&SeverityFilter::All) {
            levels = BTreeSet::from(SeverityFilter::LEVELS);
        } else if !levels.is_empty() {
            levels.insert(SeverityFilter::Pending);
        }
        Self { levels }
    }
}

impl Default for SeveritySelection {
    fn default() -> Self {
        Self {
            levels: BTreeSet::from([SeverityFilter::Critical, SeverityFilter::Pending]),
        }
    }
}

impl SeveritySelection {
    pub fn contains(&self, level: SeverityFilter) -> bool {
        match level {
            SeverityFilter::All => self.levels.len() == SeverityFilter::LEVELS.len(),
            _ => self.levels.contains(&level),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.levels.is_empty()
    }

    pub fn includes_noncritical(&self) -> bool {
        self.levels
            .iter()
            .any(|&level| level != SeverityFilter::Critical)
    }

    pub fn toggle(&mut self, level: SeverityFilter) {
        if level == SeverityFilter::All {
            if self.contains(SeverityFilter::All) {
                self.levels.clear();
            } else {
                self.levels.extend(SeverityFilter::LEVELS);
            }
        } else if !self.levels.remove(&level) {
            self.levels.insert(level);
        }
    }

    pub fn matches(&self, score: Option<f32>) -> bool {
        score.map_or_else(
            || self.contains(SeverityFilter::Pending),
            |score| self.levels.iter().any(|level| level.matches(score)),
        )
    }

    pub fn label(&self) -> String {
        if self.is_empty() {
            "Sin selección".into()
        } else if self.contains(SeverityFilter::All) {
            SeverityFilter::All.label().into()
        } else {
            self.levels
                .iter()
                .map(|level| {
                    if *level == SeverityFilter::Pending {
                        "Pendientes"
                    } else {
                        level.label()
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub enum Period {
    #[default]
    Eight = 8,
    Fifteen = 15,
    Thirty = 30,
}

impl Period {
    pub const ALL: [Self; 3] = [Self::Eight, Self::Fifteen, Self::Thirty];

    pub fn days(self) -> u64 {
        self as u64
    }

    pub fn start(self, today: chrono::NaiveDate) -> chrono::NaiveDate {
        today - chrono::Days::new(self.days() - 1)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provider {
    Nvd,
    Microsoft,
    Apple,
    RedHat,
    Oracle,
    Ubuntu,
    Debian,
}

impl Provider {
    pub const ALL: [Self; 7] = [
        Self::Nvd,
        Self::Microsoft,
        Self::Apple,
        Self::RedHat,
        Self::Oracle,
        Self::Ubuntu,
        Self::Debian,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Nvd => "NIST / NVD",
            Self::Microsoft => "Microsoft MSRC",
            Self::Apple => "Apple",
            Self::RedHat => "Red Hat",
            Self::Oracle => "Oracle Linux",
            Self::Ubuntu => "Ubuntu",
            Self::Debian => "Debian",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Providers(BTreeSet<Provider>);

impl Default for Providers {
    fn default() -> Self {
        Self(Provider::ALL.into())
    }
}

impl Providers {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn all_enabled(&self) -> bool {
        self.0.len() == Provider::ALL.len()
    }

    pub fn adds_to(&self, previous: &Self) -> bool {
        !self.0.is_subset(&previous.0)
    }

    pub fn enabled(&self, provider: Provider) -> bool {
        self.0.contains(&provider)
    }

    pub fn toggle(&mut self, provider: Option<Provider>) {
        if let Some(provider) = provider {
            if !self.0.remove(&provider) {
                self.0.insert(provider);
            }
        } else if self.all_enabled() {
            self.0.clear();
        } else {
            *self = Self::default();
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Preferences {
    #[serde(default)]
    pub providers: Providers,
    #[serde(default)]
    pub period: Period,
    pub systems: BTreeSet<System>,
    #[serde(default, alias = "severity")]
    pub severities: SeveritySelection,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn providers_default_to_all_and_persist_even_when_paused() {
        let mut prefs: Preferences = serde_json::from_str(r#"{"systems":["ubuntu"]}"#).unwrap();
        assert!(prefs.providers.all_enabled());
        prefs.providers.toggle(None);
        assert!(prefs.providers.is_empty());
        for provider in Provider::ALL {
            let restored: Preferences =
                serde_json::from_slice(&serde_json::to_vec(&prefs).unwrap()).unwrap();
            assert_eq!(restored.providers, prefs.providers);
            prefs.providers.toggle(Some(provider));
            assert!(prefs.providers.adds_to(&restored.providers));
            assert!(prefs.providers.enabled(provider));
        }
        prefs.providers.toggle(Some(Provider::Apple));
        prefs.providers.toggle(None);
        assert!(prefs.providers.all_enabled());
    }

    #[test]
    fn period_includes_today_and_survives_restart() {
        let today = chrono::NaiveDate::from_ymd_opt(2027, 1, 2).unwrap();
        let mut prefs: Preferences = serde_json::from_str(r#"{"systems":["mac_os"]}"#).unwrap();
        assert_eq!(prefs.period, Period::Eight);
        for (period, date) in [
            (Period::Eight, "2026-12-26"),
            (Period::Fifteen, "2026-12-19"),
            (Period::Thirty, "2026-12-04"),
        ] {
            assert_eq!(period.start(today).to_string(), date);
            prefs.period = period;
            let restored: Preferences =
                serde_json::from_slice(&serde_json::to_vec(&prefs).unwrap()).unwrap();
            assert_eq!(restored.period, period);
            assert_eq!(restored.systems, prefs.systems);
        }
    }

    #[test]
    fn pending_is_distinct_from_zero_and_can_be_disabled_after_migration() {
        let mut prefs: Preferences =
            serde_json::from_str(r#"{"systems":["red_hat"],"severities":["critical"]}"#).unwrap();
        assert!(prefs.severities.matches(None));
        assert!(!prefs.severities.matches(Some(0.0)));
        prefs.severities.toggle(SeverityFilter::Pending);
        let restored: Preferences =
            serde_json::from_str(&serde_json::to_string(&prefs).unwrap()).unwrap();
        assert!(!restored.severities.matches(None));
        assert!(restored.severities.matches(Some(9.5)));
    }

    #[test]
    fn severity_levels_match_the_cvss_boundaries() {
        use SeverityFilter::*;

        for (score, expected) in [
            (0.0, None),
            (0.1, Low),
            (3.9, Low),
            (4.0, Medium),
            (6.9, Medium),
            (7.0, High),
            (8.9, High),
            (9.0, Critical),
            (10.0, Critical),
        ] {
            assert_eq!(SeverityFilter::from_score(score), Some(expected));
        }
    }

    #[test]
    fn severity_preserves_legacy_preferences_and_round_trips() {
        use SeverityFilter::*;

        let default: Preferences = serde_json::from_str(r#"{"systems":["ubuntu"]}"#).unwrap();
        assert_eq!(default.severities, SeveritySelection::default());
        let all: Preferences =
            serde_json::from_str(r#"{"systems":["ubuntu"],"severity":"all"}"#).unwrap();
        assert!(all.severities.contains(All));
        let mut prefs: Preferences =
            serde_json::from_str(r#"{"systems":["ubuntu"],"severity":"high"}"#).unwrap();
        assert_eq!(prefs.severities.levels, BTreeSet::from([High, Pending]));
        prefs.severities.toggle(Critical);
        let restored: Preferences =
            serde_json::from_str(&serde_json::to_string(&prefs).unwrap()).unwrap();
        assert_eq!(
            restored.severities.levels,
            BTreeSet::from([Critical, High, Pending])
        );
        assert_eq!(restored.systems, BTreeSet::from([System::Ubuntu]));
        assert!(restored.severities.matches(Some(9.1)));
        assert!(restored.severities.matches(Some(8.0)));
        assert!(!restored.severities.matches(Some(6.9)));
    }

    #[test]
    fn toggles_all_levels_and_allows_an_empty_selection() {
        use SeverityFilter::*;

        let mut selected = SeveritySelection::default();
        selected.toggle(All);
        assert!(selected.contains(All));
        selected.toggle(High);
        assert!(!selected.contains(All));
        assert!(!selected.matches(Some(7.0)));
        assert!(selected.matches(Some(9.0)));
        selected.toggle(All);
        selected.toggle(All);
        assert!(selected.is_empty());
        assert!(!selected.matches(Some(9.0)));
    }
}
