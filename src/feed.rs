use crate::catalog::System;
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, NaiveDateTime, Utc};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io::Read, time::Duration};

const BASE: &str = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent";
const MAX_JSON_SIZE: u64 = 96 * 1024 * 1024;
const CLASSIFICATION_VERSION: u32 = 2;
pub const INTERVAL_MINUTES: u64 = 60;
pub const INTERVAL: Duration = Duration::from_secs(INTERVAL_MINUTES * 60);

#[derive(Clone, Deserialize, Serialize)]
pub struct Snapshot {
    sha256: String,
    pub updated: DateTime<Utc>,
    pub advisories: Vec<Advisory>,
    #[serde(default)]
    classification_version: u32,
}

impl Snapshot {
    pub fn reusable_sha(&self) -> Option<&str> {
        (self.classification_version == CLASSIFICATION_VERSION).then_some(self.sha256.as_str())
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Advisory {
    pub id: String,
    pub published: NaiveDateTime,
    pub score: f32,
    pub cvss: String,
    pub systems: BTreeSet<System>,
    pub summary: String,
}

impl Advisory {
    pub fn url(&self) -> String {
        format!("https://nvd.nist.gov/vuln/detail/{}", self.id)
    }
}

pub struct Source {
    http: ureq::Agent,
}

impl Source {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .timeout_global(Some(Duration::from_secs(45)))
            .user_agent(concat!(
                "Monitor-CVE/",
                env!("CARGO_PKG_VERSION"),
                " (macOS)"
            ))
            .build();
        Self {
            http: config.into(),
        }
    }

    // None indicates that the cached snapshot already has this exact content.
    pub fn refresh(&self, cached_sha: Option<&str>) -> Result<Option<Snapshot>> {
        let meta = self
            .http
            .get(format!("{BASE}.meta"))
            .call()?
            .body_mut()
            .with_config()
            .limit(8192)
            .read_to_string()?;
        let sha256 = field(&meta, "sha256")?.to_ascii_lowercase();
        ensure!(
            sha256.len() == 64 && sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "SHA-256 inválido en el feed"
        );
        if cached_sha == Some(&sha256) {
            return Ok(None);
        }
        let size: u64 = field(&meta, "size")?
            .parse()
            .context("Tamaño del feed inválido")?;
        ensure!(size <= MAX_JSON_SIZE, "El feed supera el tamaño admitido");
        let updated = DateTime::parse_from_rfc3339(field(&meta, "lastModifiedDate")?)?.to_utc();
        let mut response = self.http.get(format!("{BASE}.json.gz")).call()?;
        let mut json = Vec::with_capacity(size as usize);
        GzDecoder::new(response.body_mut().as_reader())
            .take(size + 1)
            .read_to_end(&mut json)?;
        ensure!(json.len() as u64 == size, "Tamaño inesperado del feed");
        ensure!(
            format!("{:x}", Sha256::digest(&json)) == sha256,
            "El contenido no coincide con los metadatos del NIST"
        );

        let raw: Feed = serde_json::from_slice(&json).context("Formato del feed inesperado")?;
        let mut advisories: Vec<_> = raw
            .vulnerabilities
            .into_iter()
            .filter_map(|entry| entry.cve.into_advisory())
            .collect();
        advisories.sort_unstable_by(|left, right| {
            right
                .score
                .total_cmp(&left.score)
                .then_with(|| right.published.cmp(&left.published))
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(Some(Snapshot {
            sha256,
            updated,
            advisories,
            classification_version: CLASSIFICATION_VERSION,
        }))
    }
}

fn field<'a>(meta: &'a str, key: &str) -> Result<&'a str> {
    meta.lines()
        .filter_map(|line| line.split_once(':'))
        .find_map(|(name, value)| name.eq_ignore_ascii_case(key).then(|| value.trim()))
        .with_context(|| format!("El feed no incluyó {key}"))
}

#[derive(Deserialize)]
struct Feed {
    vulnerabilities: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    cve: Cve,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cve {
    id: String,
    published: NaiveDateTime,
    vuln_status: String,
    descriptions: Vec<Description>,
    #[serde(default)]
    metrics: Metrics,
    #[serde(default)]
    configurations: Vec<Configuration>,
    #[serde(default)]
    affected: Vec<AffectedSource>,
}

impl Cve {
    fn into_advisory(self) -> Option<Advisory> {
        if self.vuln_status.eq_ignore_ascii_case("rejected") {
            return None;
        }
        let (cvss, score) = self.metrics.score()?;
        let cpe_systems = self
            .configurations
            .iter()
            .filter(|configuration| !configuration.negate)
            .flat_map(|configuration| &configuration.nodes)
            .filter(|node| !node.negate)
            .flat_map(|node| &node.cpe_match)
            .filter(|criterion| criterion.vulnerable)
            .filter_map(|criterion| System::from_cpe(&criterion.criteria));
        let published_systems = self
            .affected
            .iter()
            .flat_map(|source| &source.affected_data)
            .filter(|product| product.is_affected())
            .flat_map(AffectedProduct::systems);
        let mut systems: BTreeSet<_> = cpe_systems.chain(published_systems).collect();
        if self.describes_windows_iis(&systems) {
            systems.insert(System::Iis);
        }
        if systems.is_empty() {
            return None;
        }
        let summary = self
            .descriptions
            .iter()
            .find(|description| description.lang == "es")
            .or_else(|| {
                self.descriptions
                    .iter()
                    .find(|description| description.lang == "en")
            })
            .or_else(|| self.descriptions.first())
            .map(|description| description.value.clone())
            .unwrap_or_default();
        Some(Advisory {
            id: self.id,
            published: self.published,
            score,
            cvss: cvss.to_owned(),
            systems,
            summary,
        })
    }

    fn describes_windows_iis(&self, systems: &BTreeSet<System>) -> bool {
        // Microsoft may list only the Windows releases that receive the IIS fix.
        systems.iter().any(|system| {
            matches!(
                system,
                System::WindowsServer | System::Windows10 | System::Windows11
            )
        }) && self.descriptions.iter().any(|description| {
            if description.lang != "en" {
                return false;
            }
            let opening = description.value.split(". ").next().unwrap_or_default();
            let opening = opening.trim_start().to_ascii_lowercase();
            opening.starts_with("windows iis server ")
                || opening.starts_with("windows internet information services ")
                || opening.contains(" in windows internet information services ")
        })
    }
}

#[derive(Deserialize)]
struct Description {
    lang: String,
    value: String,
}

#[derive(Default, Deserialize)]
struct Metrics {
    #[serde(default, rename = "cvssMetricV40")]
    v40: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV31")]
    v31: Vec<Metric>,
    #[serde(default, rename = "cvssMetricV30")]
    v30: Vec<Metric>,
}

impl Metrics {
    fn score(&self) -> Option<(&'static str, f32)> {
        [("4.0", &self.v40), ("3.1", &self.v31), ("3.0", &self.v30)]
            .into_iter()
            .find_map(|(version, metrics)| {
                metrics
                    .iter()
                    .filter(|metric| (0.0..=10.0).contains(&metric.cvss_data.base_score))
                    .max_by(|left, right| {
                        (left.kind == "Primary")
                            .cmp(&(right.kind == "Primary"))
                            .then_with(|| {
                                left.cvss_data
                                    .base_score
                                    .total_cmp(&right.cvss_data.base_score)
                            })
                    })
                    .map(|metric| (version, metric.cvss_data.base_score))
            })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Metric {
    #[serde(rename = "type")]
    kind: String,
    cvss_data: CvssData,
}

#[derive(Deserialize)]
struct CvssData {
    #[serde(rename = "baseScore")]
    base_score: f32,
}

#[derive(Deserialize)]
struct Configuration {
    #[serde(default)]
    negate: bool,
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    #[serde(default)]
    negate: bool,
    #[serde(rename = "cpeMatch")]
    cpe_match: Vec<Criterion>,
}

#[derive(Deserialize)]
struct Criterion {
    vulnerable: bool,
    criteria: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AffectedSource {
    #[serde(default)]
    affected_data: Vec<AffectedProduct>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AffectedProduct {
    vendor: Option<String>,
    product: Option<String>,
    default_status: Option<String>,
    #[serde(default)]
    versions: Vec<AffectedVersion>,
    #[serde(default)]
    cpes: Vec<String>,
}

impl AffectedProduct {
    fn is_affected(&self) -> bool {
        self.default_status.as_deref() == Some("affected")
            || self.versions.iter().any(|version| {
                version.status == "affected"
                    || version
                        .changes
                        .iter()
                        .any(|change| change.status == "affected")
            })
    }

    fn systems(&self) -> impl Iterator<Item = System> + '_ {
        let named_product = self
            .vendor
            .as_deref()
            .zip(self.product.as_deref())
            .and_then(|(vendor, product)| System::from_affected_product(vendor, product));
        self.cpes
            .iter()
            .filter_map(|cpe| System::from_cpe(cpe))
            .chain(named_product)
    }
}

#[derive(Deserialize)]
struct AffectedVersion {
    status: String,
    #[serde(default)]
    changes: Vec<VersionChange>,
}

#[derive(Deserialize)]
struct VersionChange {
    status: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> serde_json::Value {
        json!({
            "id": "CVE-2099-10001",
            "published": "2099-01-01T10:12:13.123",
            "vulnStatus": "Analyzed",
            "descriptions": [
                {"lang": "en", "value": "Example"},
                {"lang": "es", "value": "Ejemplo"}
            ],
            "metrics": {
                "cvssMetricV31": [
                    {"type": "Secondary", "cvssData": {"baseScore": 9.8}},
                    {"type": "Primary", "cvssData": {"baseScore": 9.0}}
                ]
            },
            "configurations": [{
                "nodes": [{
                    "operator": "OR",
                    "cpeMatch": [
                        {"criteria": "cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*", "vulnerable": true},
                        {"criteria": "cpe:2.3:a:canonical:ubuntu_linux:25.10:*:*:*:*:*:*:*", "vulnerable": true},
                        {"criteria": "cpe:2.3:o:rockylinux:rocky_linux:9.0:*:*:*:*:*:*:*", "vulnerable": true},
                        {"criteria": "cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*", "vulnerable": false},
                        {"criteria": "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*", "vulnerable": true}
                    ]
                }, {
                    "negate": true,
                    "cpeMatch": [
                        {"criteria": "cpe:2.3:o:debian:debian_linux:*:*:*:*:*:*:*:*", "vulnerable": true}
                    ]
                }]
            }]
        })
    }

    #[test]
    fn selects_supported_affected_products_and_primary_score() {
        let cve: Cve = serde_json::from_value(fixture()).unwrap();
        let advisory = cve.into_advisory().unwrap();
        assert_eq!(
            advisory.systems,
            BTreeSet::from([System::WindowsServer, System::Ubuntu, System::Rocky])
        );
        assert_eq!((advisory.cvss.as_str(), advisory.score), ("3.1", 9.0));
        assert_eq!(advisory.summary, "Ejemplo");
    }

    #[test]
    fn retains_cves_below_critical_using_the_newest_cvss_version() {
        let mut value = fixture();
        value["metrics"]["cvssMetricV40"] =
            json!([{"type": "Secondary", "cvssData": {"baseScore": 8.9}}]);
        let cve: Cve = serde_json::from_value(value).unwrap();
        let advisory = cve.into_advisory().unwrap();
        assert_eq!((advisory.cvss.as_str(), advisory.score), ("4.0", 8.9));
    }

    #[test]
    fn excludes_rejected_cves_even_when_they_carry_metrics() {
        let mut value = fixture();
        value["vulnStatus"] = json!("Rejected");
        let cve: Cve = serde_json::from_value(value).unwrap();
        assert!(cve.into_advisory().is_none());
    }

    #[test]
    fn recognizes_explicitly_affected_products_without_nvd_cpes() {
        let mut value = fixture();
        value.as_object_mut().unwrap().remove("configurations");
        value["affected"] = json!([{"source": "security@example.com", "affectedData": [
            {"vendor": "Microsoft", "product": "Windows Server 2025 (Server Core installation)",
             "versions": [{"status": "affected"}]},
            {"vendor": "Linux", "product": "Linux", "defaultStatus": "affected"},
            {"vendor": "Apple", "product": "macOS", "versions": [{"status": "unaffected"}]},
            {"vendor": "Microsoft", "product": "Windows Defender", "defaultStatus": "affected"}
        ]}]);
        let cve: Cve = serde_json::from_value(value).unwrap();
        assert_eq!(
            cve.into_advisory().unwrap().systems,
            BTreeSet::from([System::WindowsServer, System::LinuxKernel])
        );
    }

    #[test]
    fn recognizes_dotnet_and_iis_cpes_without_selecting_the_host_os() {
        for (product, expected) in [
            (".net", System::DotNet),
            (".net_core", System::DotNet),
            (".net_framework", System::DotNet),
            ("asp.net_core", System::DotNet),
            ("internet_information_services", System::Iis),
            ("internet_information_server", System::Iis),
            ("iis", System::Iis),
        ] {
            let mut value = fixture();
            value["configurations"][0]["nodes"][0]["cpeMatch"] = json!([
                {"criteria": format!("cpe:2.3:a:microsoft:{product}:*:*:*:*:*:*:*:*"), "vulnerable": true},
                {"criteria": "cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*", "vulnerable": false}
            ]);
            let cve: Cve = serde_json::from_value(value).unwrap();
            assert_eq!(
                cve.into_advisory().unwrap().systems,
                BTreeSet::from([expected])
            );
        }
    }

    #[test]
    fn recognizes_dotnet_and_iis_by_affected_product_name() {
        for (product, expected) in [
            (".NET 8.0 runtime", System::DotNet),
            (".NET Core 3.1", System::DotNet),
            ("Microsoft .NET Framework 4.8", System::DotNet),
            ("ASP.NET Core 9.0", System::DotNet),
            ("Internet Information Services (IIS) 10.0", System::Iis),
        ] {
            let mut value = fixture();
            value.as_object_mut().unwrap().remove("configurations");
            value["affected"] = json!([{"affectedData": [
                {"vendor": "Microsoft", "product": product, "defaultStatus": "affected"}
            ]}]);
            let cve: Cve = serde_json::from_value(value).unwrap();
            assert_eq!(
                cve.into_advisory().unwrap().systems,
                BTreeSet::from([expected])
            );
        }
    }

    #[test]
    fn recognizes_iis_when_microsoft_lists_only_affected_windows_versions() {
        let mut value = fixture();
        value.as_object_mut().unwrap().remove("configurations");
        value["affected"] = json!([{"affectedData": [
            {"vendor": "Microsoft", "product": "Windows Server 2025", "defaultStatus": "affected"}
        ]}]);
        for (description, expected) in [
            (
                "A vulnerability in Windows Internet Information Services affects the server.",
                BTreeSet::from([System::WindowsServer, System::Iis]),
            ),
            (
                "Windows IIS Server Elevation of Privilege Vulnerability",
                BTreeSet::from([System::WindowsServer, System::Iis]),
            ),
            (
                "A Windows vulnerability affects the server. See guidance for deployments in Windows Internet Information Services environments.",
                BTreeSet::from([System::WindowsServer]),
            ),
        ] {
            value["descriptions"][0]["value"] = json!(description);
            let cve: Cve = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(cve.into_advisory().unwrap().systems, expected);
        }
    }

    #[test]
    fn reloads_legacy_snapshots_even_if_the_feed_hash_has_not_changed() {
        let cached = json!({
            "sha256": "example",
            "updated": "2026-12-14T00:00:00Z",
            "advisories": []
        });
        let mut snapshot: Snapshot = serde_json::from_value(cached).unwrap();
        assert_eq!(snapshot.reusable_sha(), None);
        snapshot.classification_version = 1;
        assert_eq!(snapshot.reusable_sha(), None);
        snapshot.classification_version = CLASSIFICATION_VERSION;
        assert_eq!(snapshot.reusable_sha(), Some("example"));
    }
}
