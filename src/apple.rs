use crate::{
    catalog::{Provider, System},
    feed::{Advisory, Origin, Source},
    vendors::valid_id,
};
use anyhow::{Context, Result, ensure};
use chrono::NaiveDate;
use std::collections::BTreeMap;

const SUPPORT: &str = "https://support.apple.com/en-us/";

struct Release {
    article: u32,
    name: String,
    date: NaiveDate,
}

impl Source {
    fn apple_article(&self, article: u32) -> Result<String> {
        self.agent(Provider::Apple)?
            .get(format!("{SUPPORT}{article}"))
            .call()?
            .body_mut()
            .with_config()
            .limit(8 * 1024 * 1024)
            .read_to_string()
            .context("Boletín de Apple inválido")
    }

    pub fn apple(&self, since: NaiveDate) -> Result<Vec<Advisory>> {
        let index = self.apple_article(100100)?;
        let mut rows = BTreeMap::new();
        for release in releases(&index, since)? {
            let html = self.apple_article(release.article)?;
            for row in release.advisories(&html)? {
                // Multiple macOS branches often receive the same fix.
                rows.entry(row.id.clone()).or_insert(row);
            }
        }
        Ok(rows.into_values().collect())
    }
}

// Extract visible text from a table cell or paragraph, including nested links.
fn text(fragment: &str) -> String {
    let plain: String = fragment
        .split('<')
        .enumerate()
        .map(|(index, part)| {
            if index == 0 {
                part
            } else {
                part.split_once('>').map_or("", |(_, t)| t)
            }
        })
        .collect();
    let plain = plain.replace("&nbsp;", " ");
    quick_xml::escape::unescape(&plain)
        .unwrap_or_else(|_| plain.as_str().into())
        .trim()
        .to_owned()
}

fn releases(index: &str, since: NaiveDate) -> Result<Vec<Release>> {
    let mut releases = Vec::new();
    let mut found = false;
    for row in index.split("</tr>") {
        let mut cells = row.split("<td").skip(1).filter_map(|c| {
            c.split_once('>')?
                .1
                .split_once("</td>")
                .map(|(body, _)| body)
        });
        let Some(first) = cells.next() else { continue };
        let name = text(first);
        if !name.starts_with("macOS ") {
            continue;
        }
        let Some((_, link)) = first.split_once("href=\"") else {
            continue;
        };
        let date = text(cells.nth(1).context("Falta la fecha de Apple")?);
        let Ok(date) = NaiveDate::parse_from_str(&date, "%d %b %Y") else {
            if !found {
                anyhow::bail!("Fecha de Apple inválida: {date}")
            }
            continue;
        };
        found = true;
        if date < since {
            continue;
        }
        // Never request an arbitrary URL from the HTML.
        let article = link
            .split_once('"')
            .and_then(|(url, _)| {
                url.strip_prefix(SUPPORT)
                    .or_else(|| url.strip_prefix("/en-us/"))
            })
            .context("Enlace de Apple inválido")?
            .parse()?;
        releases.push(Release {
            article,
            name,
            date,
        });
        ensure!(releases.len() <= 24, "Demasiados boletines de Apple");
    }
    ensure!(found, "No se encontró la tabla de macOS");
    releases.sort_by_key(|r| std::cmp::Reverse(r.date));
    Ok(releases)
}

impl Release {
    fn advisories(&self, html: &str) -> Result<Vec<Advisory>> {
        ensure!(
            html.contains("security content of macOS") && html.contains("</html>"),
            "Boletín de macOS incompleto"
        );
        let mut rows = Vec::new();
        let mut impact = None;
        for fragment in html.split("<p ").skip(1) {
            let Some((_, body)) = fragment.split_once('>') else {
                continue;
            };
            let Some((body, _)) = body.split_once("</p>") else {
                continue;
            };
            let line = text(body);
            if line.starts_with("Available for:") {
                impact = None;
            } else if let Some(description) = line.strip_prefix("Impact: ") {
                impact = Some(description.to_owned());
            } else if let Some(id) = line.split([':', ' ']).next().filter(|id| valid_id(id)) {
                rows.push(Advisory {
                    id: id.into(),
                    origin: Origin::Apple(self.article),
                    systems: [System::MacOs].into(),
                    published: self.date.and_time(chrono::NaiveTime::MIN),
                    score: None,
                    cvss: String::new(),
                    summary: impact
                        .as_ref()
                        .map_or_else(|| self.name.clone(), |i| format!("{} — {i}", self.name)),
                });
            }
        }
        ensure!(
            !rows.is_empty() || html.contains("no published CVE entries"),
            "Sin CVE reconocibles en {}",
            self.name
        );
        Ok(rows)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_reads_mac_releases_on_apple_support() {
        let since = NaiveDate::from_ymd_opt(2026, 12, 14).unwrap();
        let index = r#"<tr><td><a href="/en-us/123456">macOS Tahoe</a></td><td>Mac</td><td>14 Dec 2026</td></tr>
        <tr><td><a href="/en-us/987654">Safari</a></td><td>macOS Tahoe</td><td>14 Dec 2026</td></tr>
        <tr><td><a href="/en-us/987650">macOS Sonoma</a></td><td>Mac</td><td>13 Dec 2026</td></tr>"#;
        let entries = releases(index, since).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(releases(&index.replace("/en-us/", "https://example.org/"), since).is_err());
        let rows = entries[0]
            .advisories(
                r#"<html><title>About the security content of macOS Tahoe</title>
        <p class="gb">Impact: Read &amp; write</p><p class="gb">CVE-2026-1234: Reporter</p>
        <p class="gb">CVE-2026-5678</p></html>"#,
            )
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].url(), "https://support.apple.com/en-us/123456");
        assert_eq!(rows[0].formatted_publication_date(), "14/12/2026");
        assert_eq!(rows[0].summary, "macOS Tahoe — Read & write");
        assert!(rows[1].score.is_none());
        assert!(entries[0].advisories("<html>error</html>").is_err());
    }
}
