# 🛡️ CloudTrail Investigator

**Incident Investigation & Threat Analysis Console for AWS CloudTrail**

A fully client-side, browser-based forensics dashboard that turns raw AWS CloudTrail JSON exports into a prioritized, explainable security investigation — no server, no API key, no data ever leaving your machine.

---

## 📌 Overview

AWS CloudTrail logs every API call in an account, but a single incident can generate thousands of raw JSON events. Manually spotting a credential compromise, ransomware run, or insider threat inside that noise is slow and error-prone.

**CloudTrail Investigator** solves this by letting an analyst:

1. **Upload** one or more CloudTrail JSON exports at once (batch analysis)
2. **Auto-detect** threats using 8 built-in security rules
3. **Visualize** risk on a live dashboard
4. **Investigate** via a searchable log console, timeline, and a detailed per-event inspector
5. **Export** a signed, audit-ready PDF forensic report

All of this runs **entirely in the browser** — the log file never touches a server.

---

## ✨ Features

- **Multi-File Batch Upload** — select or drag-and-drop several CloudTrail JSON files at once; they're parsed concurrently and merged into one unified investigation instead of being analyzed file-by-file.
- **Command Dashboard** — total logs analyzed, active IAM identities, critical risk actions, permission failures, an animated risk gauge, service-distribution chart, and an hour × day activity heatmap.
- **Threat Origin IP Analysis** — estimated region, event volume, auth failures, and an automated threat rating per source IP.
- **IAM Identity Behavior Profiler** — per-identity risk cards that distinguish IAM users from assumed roles and flag privilege escalation or sudden activity from dormant identities.
- **Investigation Console** — searchable/filterable log table (by user, IP, or API event name) with quick filter pills (IAM, S3, Auth Failures, Root).
- **Incident Alerts & Timeline** — every triggered rule listed by severity, plus a full chronological reconstruction of the event sequence across all uploaded files combined.
- **Detailed Event Inspector** — drill into any log row for a full breakdown: source, user agent, error code, and the complete raw JSON record.
- **One-Click Forensic PDF Report** — executive summary, detailed findings, service/IP distribution, IAM risk profile, complete event log, and a remediation plan with sign-off section.
- **Dark / Light theme** toggle.
- **6 sample CloudTrail log files** included for manual-upload testing and demos (see note below on how to load them).

---

## 🧠 Threat Detection Engine

8 deterministic, explainable rules — every alert traces back to a named rule and its matching evidence (no black-box ML scoring):

| # | Rule | Severity | Trigger |
|---|------|----------|---------|
| 1 | Console login without MFA | High | `ConsoleLogin` success with `MFAUsed = No` |
| 2 | Root account activity | Critical | `userIdentity.type = Root` on any event |
| 3 | Repeated authorization failures | Medium | Multiple `AccessDenied` errors from same identity/IP |
| 4 | New credential or policy created | High | `CreateAccessKey`, `CreateUser`, `AttachUserPolicy` |
| 5 | Destructive resource deletions | Critical | `DeleteBucket`, `DeleteUser`, `DeleteTrail`, etc. |
| 6 | Ransomware / data-locking signature | Critical | Snapshot creation + KMS key disable/deletion + bucket wipes in sequence |
| 7 | Cryptomining resource hijacking | High | Bulk `RunInstances` for GPU types across multiple regions |
| 8 | Data exfiltration / public sharing | High | `PutBucketAcl` public grant, or bulk `GetObject` on sensitive buckets |

All 8 rules live inside a single function, `evaluateSecurityPolicies()`, in `script.js` — each rule is a self-contained check that appends to the alerts list and adds fixed points to the risk score. There's no separate plugin system or UI toggle yet; adding or removing a rule is a code-level change (add/remove the corresponding check inside that function), which keeps the detection logic transparent and easy to audit or extend.

---

## 🎯 Validated Attack Scenarios

Six sample CloudTrail exports are bundled to demonstrate and test the detection engine:

| Scenario | Sample File | Result |
|---|---|---|
| Normal Baseline | `sample_normal_log.json` | ✅ Low risk — MFA logins, read-only calls |
| Credential Compromise | `sample_cloudtrail_log.json` | ⚠️ High risk — no-MFA login, new access key, deleted monitoring user |
| Cryptomining Hijack | `sample_cryptomining_log.json` | ⚠️ High risk — bulk GPU instances, mining port opened, trail stopped |
| Insider Threat | `sample_insider_log.json` | 🔴 Critical — payroll/M&A file access, self-escalated keys, public bucket ACL |
| Ransomware Playbook | `sample_ransomware_log.json` | 🔴 Critical — snapshot exfil, KMS key deletion, bucket wipes, trail deleted |
| Insider Data Exfiltration (Personal Backup) | `sample_insider_threat_log.json` | ⚠️ High/Critical (85%) — no-MFA login, self-created access key, repeated auth failures. **Note:** the finance-report copy to a personal bucket is *not* separately flagged — Rule 8's filename keyword list (`salary`/`payroll`/`merger`/`confidential`) doesn't match this file's naming, and writes to personally-named buckets aren't checked by any rule yet. |

---

## 🏗️ Architecture

```
One or more CloudTrail JSON Exports
        ↓
Browser Parsing Engine (vanilla JS, in-memory only — files parsed concurrently and merged)
        ↓
Rule-Based Detection (8 heuristics score every event)
        ↓
Chart.js Visualization (gauge, bar chart, heatmap)
        ↓
html2pdf Export (signed forensic report)
```

No backend, no database, no telemetry — every step runs locally in the analyst's browser session.

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Structure | HTML5 |
| Styling | CSS3 (custom properties, dark/light theming) |
| Logic | Vanilla JavaScript (ES6) |
| Visualization | Chart.js |
| Iconography | Lucide Icons |
| Reporting | html2pdf.js |

---

## 📂 Project Structure

```
cloudtrail-investigator/
├── index.html                      # App shell & layout
├── style.css                       # Dark/light theme, cards, tables
├── script.js                       # Parsing, detection rules, rendering
└── samples/
    ├── sample_normal_log.json
    ├── sample_cloudtrail_log.json
    ├── sample_cryptomining_log.json
    ├── sample_insider_log.json
    ├── sample_ransomware_log.json
    └── sample_insider_threat_log.json
```

---

## 🚀 Getting Started

No build step, no dependencies to install — it's a static site.

```bash
git clone <repo-url>
cd cloudtrail-investigator
```

Then simply open `index.html` in your browser (or serve it locally):

```bash
python3 -m http.server 8000
# visit http://localhost:8000
```

**Usage:**
1. Drag & drop one or more CloudTrail JSON exports onto the upload area (or click to browse and multi-select). To try a bundled sample, upload any file from the `samples/` folder the same way — there is currently no separate "Load Sample" button in the UI.
2. Review the dashboard, IP/identity analysis, and incident alerts.
3. Drill into the log console and timeline to investigate specific events.
4. Click **Generate Report** to export a signed forensic PDF.

---

## 💡 Why This Project

Unlike managed tools such as GuardDuty or Splunk, CloudTrail Investigator:
- Runs **100% client-side** — zero cost, zero infrastructure, log data never leaves your machine.
- Uses **transparent, rule-based detection** — every alert is explainable, not a black box.
- Supports **multi-file batch analysis** — investigate a multi-day incident or logs from several accounts as one unified timeline.
- Produces an **audit-ready PDF report** in one click.

It's built as an end-to-end demonstration of the full incident-response workflow — parsing, detection, attribution, and reporting — rather than a wrapper around an existing managed service.

---

## 🔮 Future Scope

- Live CloudTrail streaming via S3/EventBridge for real-time detection
- ML-assisted anomaly scoring layered on top of the rule engine
- SOC integrations (Slack, SIEM, ticketing systems)
- Configurable rule engine — a UI to enable/disable or tune individual detection rules without editing code
- Multi-account / AWS Organization support

---

## 👤 Author

**Devesh Jain**
AWS Cloud Forensics Analyst · [NULLBYTE_DJ](https://github.com/) · Cybersecurity Intern, Cyberous Pvt. Ltd.

---

## 📄 License

This project is available for educational and portfolio purposes. Add a license of your choice (MIT recommended) before public release.
