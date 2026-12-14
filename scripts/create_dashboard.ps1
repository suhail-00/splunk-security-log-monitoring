<# Deploys dashboard\security_dashboard.xml to Splunk as "security_monitoring_dashboard".
   Re-running it replaces the existing dashboard with the file's current contents. #>
. "$PSScriptRoot/common.ps1"
Initialize-SplunkTls
$xml = Get-Content (Join-Path $PSScriptRoot "../dashboard/security_dashboard.xml") -Raw
$base = "/servicesNS/nobody/search/data/ui/views"
$exists = $false
try { Invoke-Splunk -Path "$base/security_monitoring_dashboard?output_mode=json" | Out-Null; $exists = $true } catch { }
try {
  if ($exists) { Invoke-Splunk -Path "$base/security_monitoring_dashboard" -Method Post -Body @{ "eai:data" = $xml } | Out-Null; "Dashboard updated" }
  else { Invoke-Splunk -Path $base -Method Post -Body @{ name = "security_monitoring_dashboard"; "eai:data" = $xml } | Out-Null; "Dashboard created" }
  "Open: http://localhost:8000/en-US/app/search/security_monitoring_dashboard"
} catch { "FAILED -> $($_.Exception.Message)" }
