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
            ("linux" | "linux kernel", "linux" | "linux kernel") => Some(Self::LinuxKernel),
            ("apple", "macos" | "mac os x" | "os x") => Some(Self::MacOs),
            ("freebsd" | "the freebsd project" | "freebsd project", "freebsd") => {
                Some(Self::FreeBsd)
            }
            _ => None,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct Preferences {
    pub systems: BTreeSet<System>,
}
