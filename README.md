# Security Log Monitoring and Analytics Platform using Splunk

A small SOC-style monitoring platform built on **Splunk Enterprise**. It ingests Windows Event Logs and a
synthetic SSH authentication log, runs eight MITRE ATT&CK-mapped detections written in SPL, raises three
scheduled alerts and shows the results on a 12-panel dashboard.

*Micro project 9 (SIH - Smart Monitoring Theme), B.Tech CSE (Cybersecurity), Alliance University.*
*Author: Mohammed Suhail. Guide: Dr. Smitha Rajagopal.*

![Architecture](docs/architecture.png)

## Headline result
A correlation search flags the one source IP that failed to log in **40 times and then succeeded as `admin`**
(`103.253.145.12`), a likely compromised account that simple failed-login counts would not single out.

![Dashboard](screenshots/10_dashboard.png)

## What it does
| # | Detection | MITRE ATT&CK |
|---|---|---|
| 1 | Failed SSH logins over time | T1110 |
| 2 | Top attacking IPs | T1110 |
| 3 | Brute force: 10+ failures from one IP in 5 minutes | T1110.001 |
| 4 | Most targeted usernames | T1110.003 |
| 5 | Successful login after brute force | T1078 |
| 6 | Privilege escalation through sudo | T1548.003 |
| 7 | Windows failed logons (Event 4625) | T1110 |
| 8 | Privileged logons and account changes (4672, 4720, 4732) | T1078, T1136 |

Alerts: **SSH Brute Force** (high), **Compromised Account After Brute Force** (critical),
**Windows Failed Logons** (medium).

## Quick start (Windows)
**Prerequisite:** Splunk Enterprise installed (the free 60-day trial is fine; alerting needs it). Splunk itself
cannot be bundled in this zip.

1. Extract the zip, for example to `C:\splunk-security-log-monitoring`.
2. Double-click **`RUN.bat`** (it asks for Administrator rights), **or** open PowerShell as Administrator and run:
   ```powershell
   cd C:\splunk-security-log-monitoring
   Get-ChildItem -Recurse | Unblock-File
   Set-ExecutionPolicy -Scope Process Bypass
   .\scripts\run_all.ps1
   ```
3. Enter your Splunk admin login when asked. The script then does everything:
   creates the `security_logs` index, adds the Windows Event Log inputs, generates and imports the 313-event SSH
   log, creates the 3 alerts, deploys the dashboard, makes 10 demo failed Windows logons, and runs a verification.
4. Open `http://localhost:8000/en-US/app/search/security_monitoring_dashboard` (set the time range to **Last 7 days**).
   The alerts fire on their schedule (every 5 to 15 minutes): *Activity > Triggered Alerts*.

Options: `-SkipWindowsInputs` (you already added them in the UI), `-SkipWindowsFailures`, `-ForceImport`,
`-SplunkHome "D:\Splunk"`. Each script also runs on its own (`generate_logs.ps1`, `import_logs.ps1`,
`create_alerts.ps1`, `create_dashboard.ps1`, `verify_in_splunk.ps1`), and re-running is safe: alerts and the dashboard
are updated, and the sample data is not loaded twice.

The searches in `searches/detections.spl` can be pasted into Search & Reporting. The sample data is timestamped relative
to when you generate it, so regenerate it if it is more than 7 days old.

## Tests
```bash
bash tests/run_tests.sh            # everything that does not need a real Splunk server
python tests/verify_detections.py  # Python-only checks
```
What the tests cover: the detection logic re-implemented in Python against the sample log (313 events, 240 failures,
6 attacker IPs, exactly 1 compromised IP, 12 sudo events); every `rex` pattern in `detections.spl`; the dashboard XML
(valid, 12 panels, all queries use `security_logs`); PowerShell syntax of all scripts; `generate_logs.ps1` run under
PowerShell 7 and its output checked by the same Python tests; and `create_alerts.ps1`, `create_dashboard.ps1` and
`verify_in_splunk.ps1` run against `tests/mock_splunk.py`, a small fake of the Splunk REST endpoints (it confirms the
exact alert settings, the intact regex text and the dashboard XML that would be sent, and that re-runs update instead of
failing). Negative tests confirm the checks fail when the compromise event is removed.

**What has not been tested here:** `run_all.ps1`, `import_logs.ps1` and the Windows Event Log input step need real Windows,
real Splunk and Administrator rights, so they were only syntax-checked. The Splunk-side results (searches, 3 triggered
alerts, dashboard) come from your own run; see `screenshots/`. If anything fails, `verify_in_splunk.ps1` shows which check.

## Repository layout
```
RUN.bat        double-click launcher (asks for Administrator rights)
scripts/       run_all.ps1 (one command), generate_logs, import_logs, create_alerts, create_dashboard,
               verify_in_splunk, common.ps1 (shared helpers)
searches/      detections.spl
dashboard/     security_dashboard.xml
data/          auth_sample.log (example output)
tests/         run_tests.sh, verify_detections.py, make_sample_data.py, mock_splunk.py
docs/          report (docx), review deck (pptx), architecture.png, presentation_script.md
screenshots/   evidence from the Splunk run
```

## Limitations
- SSH data is **synthetic**, so results show the detections work as designed, not their accuracy on real traffic.
- No false-positive rate was measured and thresholds are fixed, not tuned.
- Alerts only record a trigger; there is no automated response.
- The REST scripts skip certificate checking because a local Splunk uses a self-signed certificate; do not point them at a remote server.

## Future work
SOAR integration for automated blocking, threat-intelligence enrichment, more log sources (web, firewall, DNS),
tuning on real logs, risk-based alerting, email or ticket notifications.
