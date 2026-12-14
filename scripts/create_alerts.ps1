<# Creates the three scheduled alerts through the Splunk REST API (port 8089).
   Needs the Splunk trial/Enterprise licence (alerting is disabled on the Free licence).
   Re-running it updates alerts that already exist instead of failing. #>
. "$PSScriptRoot/common.ps1"
Initialize-SplunkTls

$alerts = @(
  @{ name = "ALERT - SSH Brute Force"
     search = 'index=security_logs sourcetype=linux_secure "Failed password" | rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)" | bin _time span=5m | stats count by _time, src_ip | where count>=10'
     cron = "*/15 * * * *"; earliest = "-7d"; severity = "4"
     description = "10+ failed SSH logins from one IP within 5 minutes (MITRE T1110)" },
  @{ name = "ALERT - Compromised Account After Brute Force"
     search = 'index=security_logs sourcetype=linux_secure ("Failed password" OR "Accepted password") | rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)" | eval status=if(searchmatch("Accepted"),"success","failure") | stats count(eval(status="failure")) AS failures count(eval(status="success")) AS successes by src_ip | where failures>=10 AND successes>=1'
     cron = "*/15 * * * *"; earliest = "-7d"; severity = "5"
     description = "Successful login from an IP with 10+ prior failures (MITRE T1078)" },
  @{ name = "ALERT - Windows Failed Logons"
     search = 'index=security_logs sourcetype=WinEventLog:Security EventCode=4625 | stats count | where count>5'
     cron = "*/5 * * * *"; earliest = "-15m"; severity = "3"
     description = "More than 5 failed Windows logons in 15 minutes (MITRE T1110)" }
)

foreach ($a in $alerts) {
  $fields = @{
    search = $a.search; description = $a.description
    is_scheduled = "1"; cron_schedule = $a.cron
    "dispatch.earliest_time" = $a.earliest; "dispatch.latest_time" = "now"
    alert_type = "number of events"; alert_comparator = "greater than"; alert_threshold = "0"
    "alert.severity" = $a.severity; "alert.track" = "1"; "alert.suppress" = "0"
  }
  $enc = [uri]::EscapeDataString($a.name)
  try {
    $exists = $false
    try { Invoke-Splunk -Path "/servicesNS/nobody/search/saved/searches/$($enc)?output_mode=json" | Out-Null; $exists = $true } catch { }
    if ($exists) { Invoke-Splunk -Path "/servicesNS/nobody/search/saved/searches/$enc" -Method Post -Body $fields | Out-Null; "Updated: $($a.name)" }
    else { $fields.name = $a.name; Invoke-Splunk -Path "/servicesNS/nobody/search/saved/searches" -Method Post -Body $fields | Out-Null; "Created: $($a.name)" }
  } catch { "FAILED: $($a.name) -> $($_.Exception.Message)" }
}
