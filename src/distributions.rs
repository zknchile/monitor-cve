use crate::{
    catalog::{Provider, System},
    feed::{Advisory, Origin, Source},
    vendors::valid_id,
};
use anyhow::{Context, Result, ensure};
use chrono::{NaiveDate, NaiveDateTime};
use serde::Deserialize;
use std::io::{BufRead, BufReader, Read};

const DSA: &str =
    "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list";
const USN: &str = "https://ubuntu.com/security/notices.json";
const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
struct Page {
    notices: Vec<Notice>,
    offset: usize,
    total_results: usize,
}

#[derive(Deserialize)]
struct Notice {
    published: NaiveDateTime,
    title: String,
    is_hidden: bool,
    cves_ids: Vec<String>,
}

fn unscored(
    id: &str,
    origin: Origin,
    system: System,
    published: NaiveDateTime,
    title: &str,
) -> Advisory {
    Advisory {
        id: id.into(),
        origin,
        systems: [system].into(),
        published,
        score: None,
        cvss: String::new(),
        summary: title.into(),
    }
}

impl Source {
    pub fn ubuntu(&self, since: NaiveDate) -> Result<Vec<Advisory>> {
        ubuntu_pages(since, |offset| {
            let bytes = self
                .agent(Provider::Ubuntu)?
                .get(format!("{USN}?limit=20&offset={offset}"))
                .call()?
                .body_mut()
                .with_config()
                .limit(MAX_BYTES)
                .read_to_vec()?;
            Ok(serde_json::from_slice(&bytes)?)
        })
    }

    pub fn debian(&self, since: NaiveDate) -> Result<Vec<Advisory>> {
        let mut response = self.agent(Provider::Debian)?.get(DSA).call()?;
        debian_list(
            BufReader::new(response.body_mut().as_reader().take(MAX_BYTES)),
            since,
        )
    }
}

fn ubuntu_pages(
    since: NaiveDate,
    mut fetch: impl FnMut(usize) -> Result<Page>,
) -> Result<Vec<Advisory>> {
    let mut rows = Vec::new();
    let mut offset = 0;
    for _ in 0..60 {
        let page = fetch(offset)?;
        ensure!(
            page.offset == offset && !page.notices.is_empty(),
            "Página de Ubuntu inválida"
        );
        offset += page.notices.len();
        let mut reached_cutoff = false;
        for notice in page.notices {
            if notice.published.date() < since {
                reached_cutoff = true;
                continue;
            }
            if !notice.is_hidden {
                for id in notice.cves_ids.iter().filter(|id| valid_id(id)) {
                    rows.push(unscored(
                        id,
                        Origin::Ubuntu,
                        System::Ubuntu,
                        notice.published,
                        &notice.title,
                    ));
                }
            }
        }
        if reached_cutoff || offset >= page.total_results {
            return Ok(rows);
        }
    }
    anyhow::bail!("Demasiadas páginas de Ubuntu")
}

fn debian_list(reader: impl BufRead, since: NaiveDate) -> Result<Vec<Advisory>> {
    let mut rows = Vec::new();
    let mut current = None;
    for line in reader.lines() {
        let line = line?;
        if let Some(header) = line.strip_prefix('[') {
            let (date, title) = header.split_once("] ").context("Cabecera DSA inválida")?;
            ensure!(title.starts_with("DSA-"), "Aviso DSA inválido");
            let date = NaiveDate::parse_from_str(date, "%d %b %Y")?;
            // The tracker lists newest notices first. Avoid reading its entire history.
            if date < since {
                return Ok(rows);
            }
            current = Some((date.and_time(chrono::NaiveTime::MIN), title.to_owned()));
        } else if let Some(ids) = line.trim().strip_prefix('{') {
            let (date, title) = current.as_ref().context("Falta la cabecera DSA")?;
            let ids = ids.strip_suffix('}').context("Lista DSA incompleta")?;
            for id in ids.split_whitespace().filter(|id| valid_id(id)) {
                rows.push(unscored(id, Origin::Debian, System::Debian, *date, title));
            }
        }
    }
    anyhow::bail!("Lista DSA vacía o incompleta")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn since() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, 14).unwrap()
    }

    #[test]
    fn debian_uses_only_explicit_cves_and_preserves_calendar_day() {
        let data = "[14 Dec 2026] DSA-1234-1 package - security update\n\t{CVE-2026-1234 TEMP-1234 CVE-2026-12345}\n\t[stable] - package 1.0\n[13 Dec 2026] DSA-1233-1 old\n\t{CVE-2025-1111}";
        let rows = debian_list(data.as_bytes(), since()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].formatted_publication_date(), "14/12/2026");
        assert_eq!(rows[0].systems, [System::Debian].into());
        assert_eq!(
            rows[1].url(),
            "https://security-tracker.debian.org/tracker/CVE-2026-12345"
        );
        assert!(debian_list("<html>".as_bytes(), since()).is_err());
        assert!(debian_list(&data.as_bytes()[..50], since()).is_err());
    }

    #[test]
    fn ubuntu_paginates_and_skips_hidden_old_and_invalid_entries() {
        let rows = ubuntu_pages(since(), |offset| {
            let date = match offset {
                0 => "2026-12-16T01:00:00",
                1 => "2026-12-14T00:00:00.123456",
                2 => "2026-12-13T23:59:59",
                _ => panic!("read past cutoff"),
            };
            Ok(serde_json::from_value(json!({
                "offset": offset, "total_results": 10,
                "notices": [{"published":date, "title":"Package update", "is_hidden":offset==0,
                "cves_ids":["CVE-2026-1234","CVE-2026-x"]}]
            }))?)
        })
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].published.date(), since());
        assert_eq!(rows[0].score, None);
        assert_eq!(rows[0].url(), "https://ubuntu.com/security/CVE-2026-1234");
    }

    #[test]
    fn ubuntu_rejects_incomplete_pages() {
        assert!(
            ubuntu_pages(since(), |_| Ok(Page {
                notices: vec![],
                offset: 0,
                total_results: 1
            }))
            .is_err()
        );
    }
}
