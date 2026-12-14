# Shared helpers: TLS handling for a local self-signed Splunk, REST calls, and a search runner.
# Works on Windows PowerShell 5.1 and PowerShell 7.
$script:SplunkBase = if ($env:SPLUNK_BASE) { $env:SPLUNK_BASE } else { "https://localhost:8089" }

function Initialize-SplunkTls {
  # Local self-signed certificate only. Do not point this at a remote Splunk server.
  if ($PSVersionTable.PSEdition -ne 'Core') {
    if (-not ("TrustAll" -as [type])) {
      Add-Type @"
using System.Net; using System.Security.Cryptography.X509Certificates;
public class TrustAll : ICertificatePolicy { public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }
"@
    }
    [System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAll
  }
}

function Get-SplunkCred {
  if (-not $global:SplunkCred) { $global:SplunkCred = Get-Credential -Message "Splunk admin login" }
  return $global:SplunkCred
}

function Invoke-Splunk {
  param([Parameter(Mandatory)][string]$Path, [string]$Method = "Get", $Body = $null)
  $p = @{ Uri = "$($script:SplunkBase)$Path"; Method = $Method; Credential = (Get-SplunkCred) }
  if ($null -ne $Body) { $p.Body = $Body }
  if ($PSVersionTable.PSEdition -eq 'Core') { $p.SkipCertificateCheck = $true; $p.Authentication = 'Basic'; if ($script:SplunkBase -like 'http:*') { $p.AllowUnencryptedAuthentication = $true } }
  Invoke-RestMethod @p
}

function Invoke-SplunkSearch {
  param([Parameter(Mandatory)][string]$Query, [string]$Earliest = "-7d")
  $body = @{ search = "search $Query"; output_mode = "csv"; earliest_time = $Earliest; latest_time = "now" }
  $csv = Invoke-Splunk -Path "/services/search/jobs/export" -Method Post -Body $body
  if ([string]::IsNullOrWhiteSpace([string]$csv)) { return @() }
  @([string]$csv | ConvertFrom-Csv)
}

function Write-Step([string]$Text) { Write-Host "`n=== $Text ===" -ForegroundColor Cyan }
