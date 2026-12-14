<#
 Generates a synthetic Linux-style SSH authentication log (313 events) for the Splunk project.
 Composition: 240 failed passwords (6 attacker IPs x 40), 1 successful login by one attacker,
 60 normal internal logins, 12 sudo-to-root events.
 Output: C:\SplunkData\auth_sample.log by default; pass -OutPath <file> to change it.
#>
param([string]$OutPath = "C:\SplunkData\auth_sample.log")
$out = $OutPath
New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null
$ci = [cultureinfo]::InvariantCulture
$rand = New-Object System.Random
$rows = @()
$attackers = "185.220.101.5","45.155.205.233","103.253.145.12","91.240.118.172","194.26.29.102","218.92.0.158"
$users = "root","admin","oracle","test","postgres","guest","pi"

# brute-force bursts
foreach ($ip in $attackers) {
  $start = (Get-Date).AddMinutes(-$rand.Next(120,2700))
  1..40 | ForEach-Object {
    $t = $start.AddSeconds($_ * $rand.Next(2,6))
    $ts = $t.ToString("MMM d HH:mm:ss",$ci)
    $u = $users[$rand.Next($users.Count)]
    $rows += [pscustomobject]@{T=$t; L="$ts web01 sshd[$($rand.Next(1000,9999))]: Failed password for invalid user $u from $ip port $($rand.Next(30000,65000)) ssh2"}
  }
}

# one successful compromise after a burst
$t = (Get-Date).AddMinutes(-90); $ts = $t.ToString("MMM d HH:mm:ss",$ci)
$rows += [pscustomobject]@{T=$t; L="$ts web01 sshd[4521]: Accepted password for admin from 103.253.145.12 port 51822 ssh2"}

# normal logins + sudo activity
1..60 | ForEach-Object {
  $t = (Get-Date).AddMinutes(-$rand.Next(1,2800)); $ts = $t.ToString("MMM d HH:mm:ss",$ci)
  $rows += [pscustomobject]@{T=$t; L="$ts web01 sshd[$($rand.Next(1000,9999))]: Accepted password for mohammed from 192.168.1.$($rand.Next(10,50)) port $($rand.Next(30000,65000)) ssh2"}
}
1..12 | ForEach-Object {
  $t = (Get-Date).AddMinutes(-$rand.Next(1,2800)); $ts = $t.ToString("MMM d HH:mm:ss",$ci)
  $cmd = @("/bin/bash","/usr/bin/apt update","/bin/cat /etc/shadow")[$rand.Next(3)]
  $rows += [pscustomobject]@{T=$t; L="$ts web01 sudo:  deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=$cmd"}
}

$rows | Sort-Object T | ForEach-Object { $_.L } | Set-Content $out
"Wrote $((Get-Content $out).Count) events to $out"
