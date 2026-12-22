# Monitor CVE

Monitor CVE is a macOS menu bar app built with Rust and GPUI. It shows recent security advisories for operating systems, Microsoft .NET (including .NET Framework and ASP.NET), and Microsoft IIS, using data from NVD, Red Hat, Oracle Linux, Ubuntu, Debian, Microsoft and Apple.

## Download and install

Download the latest ZIP from [GitHub Releases](https://github.com/zknchile/monitor-cve/releases/latest). The package is for Macs with Apple Silicon (arm64) and uses an ad hoc signature. A companion SHA-256 file is available to verify the ZIP.

1. Extract **Monitor CVE.app** and move it to **Applications** or **~/Applications**.
2. To upgrade, quit Monitor CVE from its menu bar icon before replacing the existing app. Your saved settings and read history are kept in Application Support.
3. Open the app and look for the shield in the menu bar.

## Demo

![Monitor CVE demo showing how to open the preview from the macOS menu bar, view all advisories, filter by severity, and mark new advisories as seen](docs/monitor-cve-demo.gif)

## Using the app

1. Open **Monitor CVE.app**. On first launch, **Configuración** (Settings) opens so you can select the products you use in production. Changes are saved immediately.
2. Click the shield in the menu bar for a preview of up to eight matching advisories. Each summary includes the CVE ID, severity, CVSS score, affected products, and a short description.
3. Double-click the shield or choose **Ver todos los avisos** (View all advisories) in the preview to open the full window. Select a CVE to read the official record linked to its score or advisory. Click **Copiar CVE nuevos** to copy a Markdown list of advisories marked **NEW** that match the current product, severity and publication period filters, in display order. Each entry includes the CVE ID, publication date (DD/MM/YYYY) as shown in the app, severity, CVSS score and version when available, all affected products identified by the monitor (including those outside the selected filters), the description shown in the app (or **Descripción no disponible** if missing), and the official URL. This includes unread alerts from earlier checks. Copying leaves the badges in place. The button is disabled when no matching advisories are new. Use **Actualizar** (Refresh) to check for updates immediately.
4. Close the window to keep the monitor running in the menu bar. To quit, secondary-click the shield with two fingers or Control-click it, then choose **Salir** (Quit).

To add .NET or IIS to an existing configuration, open **Configuración** and select **.NET (Framework y ASP.NET)**, **Microsoft IIS**, or both. Each option works independently of the Windows selections. Use **Actualizar** to check the latest feed immediately.

In **Configuración → Período de publicación**, choose **8 días** (default), **15 días** or **30 días**. The range includes today and uses the publication date shown on each card. It applies to the advisory list, menu bar preview and copied CVEs. A longer range starts a background download. Older critical CVEs added by expanding the range do not trigger new alerts. The selection is saved automatically.

In **Configuración → Fuentes oficiales**, choose the sources to query. All seven are enabled by default, including after an upgrade. Use **Todas** to select or clear all sources. Clearing every source pauses refreshes. Enabling a source starts a refresh. Disabling one immediately excludes its cached records, scores and product matches from both views and notifications. A CVE may still appear if another enabled source lists it. NIST / NVD controls both recent and historical NVD requests.

Use **Configuración → Severidad** to check one or more CVSS severity levels. For example, check **Crítica** (Critical) and **Alta** (High) to review both together. Use **Todas** (All) to select or clear every level at once. The app saves your selection and applies it to both **Avisos** and the menu bar preview. The default includes **Crítica** and **Pendiente de evaluación**. Existing nonempty selections also gain the pending filter on upgrade. Uncheck it to hide unscored records. A score of zero remains a separate category.

In both views, **Crítica** has a red label and **Alta** has an orange label. New critical advisories for your selected products appear first with a purple **NEW** badge. The badge persists across restarts. Select **Marcar como vistos** (Mark as read) in **Avisos** (Advisories) to clear the badges on visible advisories.

macOS requests permission to show notifications when you start monitoring a product. The app groups any new critical advisories found in the same check into a single notification. Existing advisories establish the initial baseline. Manage notification permissions in **System Settings → Notifications → Monitor CVE**.

On macOS 13 or later, enable **Configuración → Abrir al iniciar sesión** (Settings → Open at Login) to start Monitor CVE when you sign in. If macOS requires approval, you can open **Login Items** from the same section.

The interface follows the macOS light and dark appearance and uses native window materials and controls. On macOS 26 or later, the action buttons and the **Avisos / Configuración** switcher use Liquid Glass. The app's interface is currently in Spanish.

## Building on macOS

Install Rust and the macOS development tools. The packaging script uses Xcode in `/Applications/Xcode.app` by default. Set `DEVELOPER_DIR` if your Xcode installation is elsewhere.

From the repository root, build and open the app:

```sh
./scripts/package-macos.sh
open "target/Monitor CVE.app"
```

Run the tests with:

```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer cargo test --locked
```

## Data and coverage

- The app checks the selected official sources every hour. It uses the [NVD recent feed](https://nvd.nist.gov/vuln/data-feeds), recent public CVEs in the [Red Hat Security Data API](https://access.redhat.com/hydra/rest/securitydata), [Oracle Linux OVAL](https://linux.oracle.com/security/oval/), [Ubuntu Security Notices](https://ubuntu.com/security/notices), the [Debian Security Tracker DSA list](https://salsa.debian.org/security-tracker-team/security-tracker/-/blob/master/data/DSA/list), the [Microsoft Security Response Center API](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API) and [Apple security releases](https://support.apple.com/en-us/100100). For 15 or 30 days, the [NVD CVE API](https://nvd.nist.gov/developers/vulnerabilities) supplements the recent feed. The initial historical download can take several minutes. The monitor reuses the historical data for the day when it covers the selected range. Recent distribution advisories may reference older CVEs. Ubuntu and Debian contribute explicit CVE IDs, advisory titles and dates, without an independent CVSS score. Debian coverage includes DSA notices only. The monitor retains the last successful data for each unavailable source and identifies the failed sources in the status bar.
- Microsoft coverage includes Windows Server, Windows 10 and 11, .NET and IIS. The monitor uses the earliest revision date in each MSRC record. A week without new Microsoft advisories can return zero matches. Apple coverage includes macOS release bulletins only. The monitor reads CVE IDs from Apple Support and links to the newest matching bulletin when Apple is the displayed source. Apple bulletins do not supply a CVSS score here.
- Entries with the same CVE ID share a single card and combine affected products. The displayed score uses NVD CVSS 4.0 or 3.x first, then the highest Microsoft CVSS 4.0 or 3.x score among matched products, then Red Hat CVSS 3.x, then Oracle CVSS 3.x. The card identifies the source. **Pendiente de evaluación** means none of the downloaded records provided a supported score. The app checks again at each refresh and sends notifications only for critical scores.
- The app uses CPE identifiers and affected product names. It also recognizes IIS advisories that identify IIS in the description and list affected Windows releases. The official CVE record lists affected versions and any applicable conditions. [CVSS severity scale](https://www.first.org/cvss/v4.0/specification-document#Qualitative-Severity-Rating-Scale) · [NIST vulnerability metrics](https://nvd.nist.gov/vuln-metrics/cvss) · [NVD record fields](https://nvd.nist.gov/developers/vulnerabilities) · [Example IIS advisory](https://nvd.nist.gov/vuln/detail/cve-2026-70024)
- The app keeps its last downloaded copy if a connection fails. Settings and cached data are stored in `~/Library/Application Support/Monitor CVE`.
