<# Loads the generated SSH log into Splunk. Run in an elevated PowerShell.
   Prompts for your Splunk credentials (nothing is stored in this file).
   Skips the import if linux_secure events are already present, so you do not double-load the data. #>
param([string]$SplunkHome = "C:\Program Files\Splunk", [string]$LogPath = "C:\SplunkData\auth_sample.log", [switch]$Force)
. "$PSScriptRoot/common.ps1"
Initialize-SplunkTls
$cred = Get-SplunkCred
$auth = "$($cred.UserName):$($cred.GetNetworkCredential().Password)"
$splunk = Join-Path $SplunkHome "bin\splunk.exe"
if (-not (Test-Path $LogPath)) { throw "Log file not found: $LogPath  (run generate_logs.ps1 first)" }

$ErrorActionPreference = "Continue"
& $splunk add index security_logs -auth $auth | Out-Null    # fine if it already exists
$have = 0
try { $have = [int](Invoke-SplunkSearch 'index=security_logs sourcetype=linux_secure | stats count' '-30d')[0].count } catch { }
if ($have -gt 0 -and -not $Force) { Write-Host "Already loaded: $have linux_secure events. Skipping (use -Force to load again)."; return }
& $splunk add oneshot $LogPath -index security_logs -sourcetype linux_secure -auth $auth
