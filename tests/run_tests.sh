#!/usr/bin/env bash
# Runs every test that does not need a real Splunk server.
#   1. Python checks of the detection logic, regexes and dashboard XML
#   2. If PowerShell 7 (pwsh) is installed: syntax-check all scripts, run generate_logs.ps1,
#      and run create_alerts / create_dashboard / verify_in_splunk against tests/mock_splunk.py
set -e
cd "$(dirname "$0")/.."
python3 tests/verify_detections.py | tail -3
command -v pwsh >/dev/null || { echo "pwsh not installed: skipping PowerShell tests"; exit 0; }
export DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1
pwsh -NoProfile -Command '$bad=0; Get-ChildItem scripts/*.ps1 | % { $e=$null;$t=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$t,[ref]$e); if($e.Count){$bad++; "SYNTAX ERROR $($_.Name): $($e[0].Message)"} }; if($bad){exit 1}; "PowerShell syntax OK"'
pwsh -NoProfile -File scripts/generate_logs.ps1 -OutPath /tmp/gen_test.log
python3 tests/verify_detections.py /tmp/gen_test.log | tail -1
export SPLUNK_BASE=http://127.0.0.1:18089
python3 tests/mock_splunk.py /tmp/gen_test.log 18089 & MP=$!; trap 'kill $MP 2>/dev/null' EXIT; sleep 1
pwsh -NoProfile -Command '$global:SplunkCred = New-Object System.Management.Automation.PSCredential("admin",(ConvertTo-SecureString "x" -AsPlainText -Force)); ./scripts/create_alerts.ps1; ./scripts/create_dashboard.ps1; ./scripts/verify_in_splunk.ps1; exit $LASTEXITCODE'
