use crate::{
    catalog::{Provider, System},
    feed::{Advisory, Origin, Source},
};
use anyhow::{Context, Result, ensure};
use bzip2::read::BzDecoder;
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use quick_xml::{
    Reader,
    events::{BytesStart, Event},
};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{BufRead, BufReader, Read},
};

const MAX_BYTES: u64 = 48 * 1024 * 1024;

pub(crate) fn valid_id(id: &str) -> bool {
    let Some((year, number)) = id.strip_prefix("CVE-").and_then(|s| s.split_once('-')) else {
        return false;
    };
    year.len() == 4
        && number.len() >= 4
        && year
            .bytes()
            .chain(number.bytes())
            .all(|b| b.is_ascii_digit())
}

#[derive(Deserialize)]
struct RedHat {
    #[serde(rename = "CVE")]
    id: String,
    public_date: DateTime<Utc>,
    bugzilla_description: Option<String>,
    cvss3_score: Option<String>,
    cvss3_scoring_vector: Option<String>,
    package_state: Option<Vec<Package>>,
    affected_packages: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Package {
    product_name: String,
    fix_state: String,
    package_name: String,
}

impl RedHat {
    fn advisory(self) -> Option<Advisory> {
        if !valid_id(&self.id) {
            return None;
        }
        let mut systems = BTreeSet::new();
        for package in self.package_state.iter().flatten() {
            if System::from_affected_product("red hat", &package.product_name)
                != Some(System::RedHat)
                || !matches!(
                    package.fix_state.as_str(),
                    "Affected" | "Fix deferred" | "Will not fix" | "New"
                )
            {
                continue;
            }
            systems.insert(System::RedHat);
            if matches!(package.package_name.as_str(), "kernel" | "kernel-rt") {
                systems.insert(System::LinuxKernel);
            }
        }
        // Released fixes may appear only as Enterprise Linux RPM builds.
        for rpm in self.affected_packages.iter().flatten() {
            if rpm
                .rsplit_once(".el")
                .is_some_and(|(_, release)| release.starts_with(|c: char| c.is_ascii_digit()))
            {
                systems.insert(System::RedHat);
                if rpm.starts_with("kernel-0:") || rpm.starts_with("kernel-rt-0:") {
                    systems.insert(System::LinuxKernel);
                }
            }
        }
        if systems.is_empty() {
            return None;
        }
        let score = self
            .cvss3_score
            .and_then(|s| s.parse::<f32>().ok())
            .filter(|v| (0.0..=10.0).contains(v));
        let version = match self
            .cvss3_scoring_vector
            .as_deref()
            .and_then(|v| v.split_once('/'))
        {
            Some(("CVSS:3.1", _)) => "3.1",
            Some(("CVSS:3.0", _)) => "3.0",
            _ => "3.x",
        };
        Some(Advisory {
            id: self.id,
            published: self.public_date.naive_utc(),
            score,
            origin: Origin::RedHat,
            cvss: version.into(),
            systems,
            summary: self.bugzilla_description.unwrap_or_default(),
        })
    }
}

impl Source {
    pub fn red_hat(&self, since: NaiveDate) -> Result<Vec<Advisory>> {
        let mut rows = Vec::new();
        let mut previous = None;
        for page in 1..=20 {
            let url = format!(
                "https://access.redhat.com/hydra/rest/securitydata/cve.json?after={since}&per_page=1000&include_package_state=true&page={page}"
            );
            let data = self
                .agent(Provider::RedHat)?
                .get(url)
                .call()?
                .body_mut()
                .with_config()
                .limit(MAX_BYTES)
                .read_to_vec()?;
            let entries: Vec<RedHat> = serde_json::from_slice(&data)?;
            let count = entries.len();
            if let Some(first) = entries.first() {
                ensure!(
                    previous.as_ref() != Some(&first.id),
                    "Página repetida de Red Hat"
                );
                previous = Some(first.id.clone());
            }
            rows.extend(entries.into_iter().filter_map(RedHat::advisory));
            if count < 1000 {
                return Ok(rows);
            }
        }
        anyhow::bail!("Demasiadas páginas de Red Hat")
    }

    pub fn oracle(&self, since: NaiveDate, today: NaiveDate) -> Result<Vec<Advisory>> {
        let mut rows = Vec::new();
        for year in since.year()..=today.year() {
            let url =
                format!("https://linux.oracle.com/security/oval/com.oracle.elsa-{year}.xml.bz2");
            let mut response = self.agent(Provider::Oracle)?.get(url).call()?;
            let compressed = response.body_mut().as_reader().take(MAX_BYTES);
            let xml = BzDecoder::new(BufReader::new(compressed)).take(256 * 1024 * 1024);
            rows.extend(oracle_advisories(BufReader::new(xml), since)?);
        }
        Ok(rows)
    }
}

fn attribute(tag: &BytesStart<'_>, name: &str) -> Result<Option<String>> {
    Ok(tag.try_get_attribute(name)?.map(|a| a.value.into_owned()))
}

fn oracle_advisories(input: impl BufRead, since: NaiveDate) -> Result<Vec<Advisory>> {
    let mut reader = Reader::from_reader(input);
    let mut buf = Vec::new();
    let mut text = Vec::new();
    let mut rows = BTreeMap::<String, Advisory>::new();
    let mut issued = None;
    let mut title = String::new();
    let mut saw_issue = false;
    loop {
        buf.clear();
        text.clear();
        match reader.read_event_into(&mut buf)? {
            Event::Start(tag) if tag.name().as_ref() == "definition" => {
                issued = None;
                title.clear();
            }
            Event::Start(tag) if tag.name().as_ref() == "title" => {
                title = reader
                    .read_text_into(tag.name(), &mut text)?
                    .trim()
                    .to_string();
            }
            Event::Empty(tag) if tag.name().as_ref() == "issued" => {
                let date: NaiveDate = attribute(&tag, "date")?
                    .context("Falta fecha de Oracle")?
                    .parse()?;
                saw_issue = true;
                issued = (date >= since).then_some(date);
            }
            Event::Start(tag) if tag.name().as_ref() == "cve" => {
                let Some(date) = issued else { continue };
                let id = reader
                    .read_text_into(tag.name(), &mut text)?
                    .trim()
                    .to_string();
                if !valid_id(&id) {
                    continue;
                }
                let metric = attribute(&tag, "cvss3")?.unwrap_or_default();
                let mut parts = metric.split('/');
                let score = parts
                    .next()
                    .and_then(|v| v.parse::<f32>().ok())
                    .filter(|v| (0.0..=10.0).contains(v));
                let version = match parts.next() {
                    Some("CVSS:3.1") => "3.1",
                    Some("CVSS:3.0") => "3.0",
                    _ => "3.x",
                };
                let published = attribute(&tag, "public")?
                    .and_then(|d| NaiveDate::parse_from_str(&d, "%Y%m%d").ok())
                    .unwrap_or(date);
                if rows.get(&id).is_some_and(|old| old.score >= score) {
                    continue;
                }
                rows.insert(
                    id.clone(),
                    Advisory {
                        id,
                        published: published.and_time(chrono::NaiveTime::MIN),
                        score,
                        cvss: version.into(),
                        origin: Origin::Oracle,
                        systems: BTreeSet::from([System::Oracle]),
                        summary: title.clone(),
                    },
                );
            }
            Event::End(tag) if tag.name().as_ref() == "definitions" => {
                ensure!(saw_issue, "Faltan boletines de Oracle");
                return Ok(rows.into_values().collect());
            }
            Event::Eof => anyhow::bail!("Archivo OVAL incompleto"),
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rhel_requires_evidence_and_preserves_the_vendor_score() {
        let mut value = json!({
            "CVE":"CVE-2026-145930", "public_date":"2026-12-16T15:12:16Z",
            "cvss3_score":"7.8", "cvss3_scoring_vector":"CVSS:3.1/AV:L",
            "package_state":[{"product_name":"Red Hat Enterprise Linux 8","fix_state":"Affected","package_name":"kernel"}]
        });
        let entry: RedHat = serde_json::from_value(value.clone()).unwrap();
        let row = entry.advisory().unwrap();
        assert_eq!(row.score, Some(7.8));
        assert_eq!(
            row.systems,
            BTreeSet::from([System::RedHat, System::LinuxKernel])
        );
        value["package_state"][0]["fix_state"] = json!("Not affected");
        let entry: RedHat = serde_json::from_value(value).unwrap();
        assert!(entry.advisory().is_none());
    }

    #[test]
    fn oracle_uses_explicit_ids_only_and_filters_old_errata() {
        let archive = br#"<definitions><definition><title>ELSA</title><advisory>
            <issued date="2026-12-16"/>
            <cve cvss3="7.8/CVSS:3.1/AV:L" public="20261215">CVE-2026-145930</cve>
            <cve>CVE-2026-97053</cve></advisory></definition></definitions>"#;
        let rows = oracle_advisories(&archive[..], "2026-12-10".parse().unwrap()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].score, Some(7.8));
        assert_eq!(rows[1].score, None);
        assert!(
            oracle_advisories(&archive[..], "2026-12-17".parse().unwrap())
                .unwrap()
                .is_empty()
        );
    }
}
