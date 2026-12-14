<# Checks the live Splunk instance: data loaded, detections return the expected results,
   the 3 alerts and the dashboard exist. Exit code 0 = all passed. #>
. "$PSScriptRoot/common.ps1"
Initialize-SplunkTls
$script:pass = 0; $script:fail = 0
function Check([string]$Name, [bool]$Ok, [string]$Detail = "") {
  if ($Ok) { $script:pass++; Write-Host ("PASS  " + $Name + "  [" + $Detail + "]") -ForegroundColor Green }
  else { $script:fail++; Write-Host ("FAIL  " + $Name + "  [" + $Detail + "]") -ForegroundColor Red }
}
function Count([string]$Q) { try { $r = Invoke-SplunkSearch $Q; if ($r.Count -eq 0) { 0 } else { [int]$r[0].count } } catch { -1 } }

Write-Step "Verifying Splunk deployment"
$total = Count 'index=security_logs sourcetype=linux_secure | stats count'
Check "SSH sample loaded (313 events)" ($total -eq 313) "$total"
$failed = Count 'index=security_logs sourcetype=linux_secure "Failed password" | stats count'
Check "D1 failed SSH logins = 240" ($failed -eq 240) "$failed"
$att = Count 'index=security_logs sourcetype=linux_secure "Failed password" | rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)" | stats dc(src_ip) AS count'
Check "D2 six attacker IPs" ($att -eq 6) "$att"
$comp = Count 'index=security_logs sourcetype=linux_secure ("Failed password" OR "Accepted password") | rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)" | eval status=if(searchmatch("Accepted"),"success","failure") | stats count(eval(status="failure")) AS failures count(eval(status="success")) AS successes by src_ip | where failures>=10 AND successes>=1 | stats count'
Check "D5 exactly one compromised IP" ($comp -eq 1) "$comp"
$sudo = Count 'index=security_logs sourcetype=linux_secure sudo "USER=root" | stats count'
Check "D6 twelve sudo-to-root events" ($sudo -eq 12) "$sudo"
$win = Count 'index=security_logs sourcetype=WinEventLog:Security | stats count'
Check "Windows Security events present" ($win -gt 0) "$win"
$w4625 = Count 'index=security_logs sourcetype=WinEventLog:Security EventCode=4625 | stats count'
Check "Windows failed logons (4625) present" ($w4625 -gt 0) "$w4625"

try {
  $names = @((Invoke-Splunk -Path "/servicesNS/nobody/search/saved/searches?search=ALERT&count=0&output_mode=json").entry | ForEach-Object { $_.name })
  foreach ($n in "ALERT - SSH Brute Force","ALERT - Compromised Account After Brute Force","ALERT - Windows Failed Logons") { Check "Alert exists: $n" ($names -contains $n) }
} catch { Check "Alerts readable" $false $_.Exception.Message }
try { Invoke-Splunk -Path "/servicesNS/nobody/search/data/ui/views/security_monitoring_dashboard?output_mode=json" | Out-Null; Check "Dashboard exists" $true } catch { Check "Dashboard exists" $false }

Write-Host "`n$($script:pass) passed, $($script:fail) failed"
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
