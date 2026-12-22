use crate::{
    catalog::{Provider, System},
    feed::{Advisory, Origin, Source},
    vendors::valid_id,
};
use anyhow::{Result, ensure};
use chrono::{Datelike, NaiveDate, NaiveDateTime};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};

#[derive(Deserialize)]
struct Bulletin {
    #[serde(rename = "ProductTree")]
    tree: Tree,
    #[serde(rename = "Vulnerability")]
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct Tree {
    #[serde(rename = "FullProductName")]
    products: Vec<Product>,
}

#[derive(Deserialize)]
struct Product {
    #[serde(rename = "ProductID")]
    id: String,
    #[serde(rename = "Value")]
    name: String,
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "CVE")]
    id: String,
    #[serde(rename = "Title")]
    title: Title,
    #[serde(rename = "ProductStatuses")]
    statuses: Vec<Status>,
    #[serde(rename = "CVSSScoreSets")]
    scores: Vec<Score>,
    #[serde(rename = "RevisionHistory")]
    revisions: Vec<Revision>,
}

#[derive(Deserialize)]
struct Title {
    #[serde(rename = "Value")]
    value: Option<String>,
}

#[derive(Deserialize)]
struct Status {
    #[serde(rename = "Type")]
    kind: u8,
    #[serde(rename = "ProductID")]
    products: Vec<String>,
}

#[derive(Deserialize)]
struct Revision {
    #[serde(rename = "Date")]
    date: NaiveDateTime,
}

#[derive(Deserialize)]
struct Score {
    #[serde(rename = "BaseScore")]
    base: f32,
    #[serde(rename = "Vector")]
    vector: Option<String>,
    #[serde(rename = "ProductID")]
    products: Vec<String>,
}

impl Source {
    pub fn microsoft(&self, since: NaiveDate, today: NaiveDate) -> Result<Vec<Advisory>> {
        let mut rows = Vec::new();
        let mut month = since.with_day(1).unwrap();
        while month <= today {
            let url = format!(
                "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/{}",
                month.format("%Y-%b")
            );
            let bytes = self
                .agent(Provider::Microsoft)?
                .get(url)
                .header("Accept", "application/json")
                .call()?
                .body_mut()
                .with_config()
                .limit(96 * 1024 * 1024)
                .read_to_vec()?;
            let bulletin: Bulletin = serde_json::from_slice(&bytes)?;
            rows.extend(bulletin.advisories(since)?);
            month = month.checked_add_months(chrono::Months::new(1)).unwrap();
        }
        Ok(rows)
    }
}

impl Bulletin {
    fn advisories(self, since: NaiveDate) -> Result<Vec<Advisory>> {
        ensure!(!self.tree.products.is_empty(), "Catálogo MSRC vacío");
        let products: HashMap<_, _> = self
            .tree
            .products
            .into_iter()
            .filter_map(|p| {
                System::from_affected_product("Microsoft", &p.name).map(|system| (p.id, system))
            })
            .collect();
        Ok(self
            .entries
            .into_iter()
            .filter_map(|v| v.advisory(&products, since))
            .collect())
    }
}

impl Entry {
    fn advisory(self, products: &HashMap<String, System>, since: NaiveDate) -> Option<Advisory> {
        // MSRC leaves ReleaseDate unset and revisions are not necessarily ordered.
        let published = self.revisions.iter().map(|r| r.date).min()?;
        if published.date() < since || !valid_id(&self.id) {
            return None;
        }
        // CVRF status 3 is Known Affected.
        let affected: HashMap<_, _> = self
            .statuses
            .iter()
            .filter(|s| s.kind == 3)
            .flat_map(|s| &s.products)
            .filter_map(|id| products.get(id).map(|s| (id, *s)))
            .collect();
        if affected.is_empty() {
            return None;
        }
        let mut systems: BTreeSet<_> = affected.values().copied().collect();
        let summary = self.title.value.unwrap_or_default();
        if systems.iter().any(|s| {
            matches!(
                s,
                System::Windows10 | System::Windows11 | System::WindowsServer
            )
        }) && System::from_affected_product("Microsoft", &summary) == Some(System::Iis)
        {
            systems.insert(System::Iis);
        }
        let metric = self
            .scores
            .iter()
            .filter(|s| s.products.iter().any(|id| affected.contains_key(id)))
            .filter_map(|s| {
                let version = s
                    .vector
                    .as_deref()?
                    .strip_prefix("CVSS:")?
                    .split_once('/')?
                    .0;
                (matches!(version, "3.0" | "3.1" | "4.0") && (0.0..=10.0).contains(&s.base))
                    .then_some((s.base, version))
            })
            .max_by(|a, b| a.0.total_cmp(&b.0));
        Some(Advisory {
            id: self.id,
            published,
            systems,
            summary,
            origin: Origin::Microsoft,
            score: metric.map(|m| m.0),
            cvss: metric.map(|m| m.1).unwrap_or_default().into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    #[ignore = "queries a published MSRC bulletin"]
    fn live_microsoft_bulletin() {
        let start = NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
        let rows = Source::new(Default::default())
            .microsoft(start, start.with_day(31).unwrap())
            .unwrap();
        println!("MSRC December: {} CVEs", rows.len());
        for system in [
            System::WindowsServer,
            System::Windows11,
            System::Windows10,
            System::DotNet,
            System::Iis,
        ] {
            assert!(
                rows.iter().any(|r| r.systems.contains(&system)),
                "{system:?}"
            );
        }
    }

    #[test]
    fn matches_scores_and_affected_products_by_id() {
        let data = json!({
            "ProductTree":{"FullProductName":[{"ProductID":"1","Value":"Windows Server 2022"},{"ProductID":"2","Value":"Microsoft .NET 8.0"}]},
            "Vulnerability":[{"CVE":"CVE-2026-12345","Title":{"Value":"Microsoft Internet Information Services vulnerability"},
                "ProductStatuses":[{"Type":3,"ProductID":["1"]},{"Type":4,"ProductID":["2"]}],
                "RevisionHistory":[{"Date":"2026-12-19T14:00:00"},{"Date":"2026-12-10T08:00:00"}],
                "CVSSScoreSets":[{"BaseScore":9.9,"ProductID":["2"],"Vector":"CVSS:3.1/AV:N"},{"BaseScore":7.5,"ProductID":["1"],"Vector":"CVSS:3.1/AV:N"}]}]
        });
        let since = NaiveDate::from_ymd_opt(2026, 12, 10).unwrap();
        let bulletin: Bulletin = serde_json::from_value(data.clone()).unwrap();
        let rows = bulletin.advisories(since).unwrap();
        assert_eq!(rows[0].score, Some(7.5));
        assert_eq!(rows[0].systems, [System::WindowsServer, System::Iis].into());
        assert!(rows[0].url().ends_with("/vulnerability/CVE-2026-12345"));
        let bulletin: Bulletin = serde_json::from_value(data).unwrap();
        assert!(
            bulletin
                .advisories(since.succ_opt().unwrap())
                .unwrap()
                .is_empty()
        );
    }
}
