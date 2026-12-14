<#
 One-command setup: index, Windows inputs, sample data, import, alerts, dashboard, verification.
 Run from an ELEVATED PowerShell (or double-click RUN.bat in the folder above).
 Splunk Enterprise must already be installed (it cannot be bundled here).
   -SkipWindowsInputs     use this if you already added the Windows Event Log inputs in the Splunk UI
   -SkipWindowsFailures   do not create the 10 demo failed logons (they use a fake local account)
   -ForceImport           load the SSH sample again even if it is already in Splunk
#>
param([string]$SplunkHome = "C:\Program Files\Splunk", [switch]$SkipWindowsInputs, [switch]$SkipWindowsFailures, [switch]$ForceImport)
$ErrorActionPreference = "Continue"
. "$PSScriptRoot/common.ps1"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw "Please run this in an elevated (Administrator) PowerShell." }
$splunk = Join-Path $SplunkHome "bin\splunk.exe"
if (-not (Test-Path $splunk)) { throw "splunk.exe not found at $splunk. Install Splunk Enterprise first, or pass -SplunkHome." }
Initialize-SplunkTls
$cred = Get-SplunkCred
$auth = "$($cred.UserName):$($cred.GetNetworkCredential().Password)"

Write-Step "1/7 Create index security_logs"
& $splunk add index security_logs -auth $auth | Out-Host    # an 'already exists' message is fine

Write-Step "2/7 Windows Event Log inputs"
if ($SkipWindowsInputs) { Write-Host "Skipped (-SkipWindowsInputs)." } else {
  $conf = Join-Path $SplunkHome "etc\apps\search\local\inputs.conf"
  New-Item -ItemType Directory -Force (Split-Path $conf) | Out-Null
  $existing = if (Test-Path $conf) { Get-Content $conf -Raw } else { "" }
  $changed = $false
  foreach ($ch in "Security","System","Application") {
    if ($existing -notmatch [regex]::Escape("[WinEventLog://$ch]")) {
      Add-Content $conf "`r`n[WinEventLog://$ch]`r`ndisabled = 0`r`nindex = security_logs`r`nstart_from = oldest`r`ncurrent_only = 0`r`n"
      $changed = $true
    }
  }
  if ($changed) {
    Write-Host "Inputs added; restarting Splunk (about a minute)..."
    Restart-Service splunkd
    for ($i = 0; $i -lt 40; $i++) { Start-Sleep 5; try { Invoke-Splunk -Path "/services/server/info?output_mode=json" | Out-Null; break } catch { } }
  } else { Write-Host "Inputs already configured." }
}

Write-Step "3/7 Generate SSH sample data"
& "$PSScriptRoot/generate_logs.ps1"

Write-Step "4/7 Import into Splunk"
if ($ForceImport) { & "$PSScriptRoot/import_logs.ps1" -SplunkHome $SplunkHome -Force } else { & "$PSScriptRoot/import_logs.ps1" -SplunkHome $SplunkHome }

Write-Step "5/7 Create alerts"
& "$PSScriptRoot/create_alerts.ps1"

Write-Step "6/7 Deploy dashboard"
& "$PSScriptRoot/create_dashboard.ps1"

if (-not $SkipWindowsFailures) {
  Write-Host "`nCreating 10 demo failed Windows logons (fake local account) so the Windows alert has data..."
  1..10 | ForEach-Object { net use \\localhost\IPC$ /user:fakeuser "WrongPass$_" 2>$null | Out-Null }
}

Write-Step "7/7 Verify (waiting 30 s for indexing)"
Start-Sleep 30
& "$PSScriptRoot/verify_in_splunk.ps1"
Write-Host "`nDone. Dashboard: http://localhost:8000/en-US/app/search/security_monitoring_dashboard"
Write-Host "Alerts fire on their schedule (every 5 to 15 minutes): Activity > Triggered Alerts."
