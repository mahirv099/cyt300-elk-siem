# DC01 — install Winlogbeat 9.4.7 and ship to Logstash 10.10.99.10:5044.
# Run on DC01 as the domain Administrator, after the Winlogbeat ingest pipelines
# were loaded (see winlogbeat-setup-pipelines.yml). Stops before installing the
# service if the config test or the Logstash connection test fails. Safe to re-run.

$ErrorActionPreference = 'Stop'
$share = '\\vmware-host\Shared Folders\dc01-share'
$work  = 'C:\clinic'
$zip   = 'winlogbeat-9.4.7-windows-x86_64.zip'
$dest  = 'C:\Program Files\Winlogbeat'

function Section([string]$t) { Write-Host ''; Write-Host "=== $t ===" -ForegroundColor Cyan }
function Short([string]$m, [int]$n = 160) { $m = ($m -replace '\s+', ' ').Trim(); if ($m.Length -gt $n) { $m.Substring(0, $n) + '...' } else { $m } }

New-Item -ItemType Directory -Path $work -Force | Out-Null
Start-Transcript -Path "$work\step5-transcript.txt" -Force | Out-Null

Section '1. Copy from the share and check the checksum'
foreach ($f in $zip, "$zip.sha512", 'winlogbeat.yml') { Copy-Item -Path (Join-Path $share $f) -Destination $work -Force }
Get-ChildItem $work -File | Unblock-File
$ok = (Get-FileHash "$work\$zip" -Algorithm SHA512).Hash -eq ((Get-Content "$work\$zip.sha512") -split '\s+')[0]
if (-not $ok) { throw 'SHA-512 of the Winlogbeat zip does not match: stop.' }
Write-Host 'SHA-512 matches.'

Section '2. Unpack to C:\Program Files\Winlogbeat and put our winlogbeat.yml in place'
if (Get-Service -Name winlogbeat -ErrorAction SilentlyContinue) { Stop-Service -Name winlogbeat -Force }
Expand-Archive -Path "$work\$zip" -DestinationPath "$work\wlb" -Force
if (-not (Test-Path $dest)) { New-Item -ItemType Directory -Path $dest | Out-Null }
Copy-Item -Path "$work\wlb\winlogbeat-9.4.7-windows-x86_64\*" -Destination $dest -Recurse -Force
if (-not (Test-Path "$dest\winlogbeat.yml.vendor")) { Copy-Item "$dest\winlogbeat.yml" "$dest\winlogbeat.yml.vendor" }
Copy-Item "$work\winlogbeat.yml" "$dest\winlogbeat.yml" -Force
Get-ChildItem $dest -Recurse -File | Unblock-File
Set-Location $dest

Section '3. Version, config test, Logstash connection test'
.\winlogbeat.exe version
.\winlogbeat.exe test config -c .\winlogbeat.yml
if ($LASTEXITCODE -ne 0) { throw 'Config test failed: service not installed.' }
.\winlogbeat.exe test output -c .\winlogbeat.yml
if ($LASTEXITCODE -ne 0) { throw 'Logstash connection test failed: service not installed. Check the FW01 LAN rule to 10.10.99.10:5044.' }

Section '4. Install and start the service'
if (-not (Get-Service -Name winlogbeat -ErrorAction SilentlyContinue)) {
    & "$dest\install-service-winlogbeat.ps1" | Out-Null
}
Start-Service -Name winlogbeat
Write-Host 'Waiting 30 s for the first batches...'
Start-Sleep -Seconds 30

Section 'VERIFICATION'
Get-Date | Out-String | Write-Host
Get-Service -Name winlogbeat | Format-Table Name, Status, StartType -AutoSize | Out-String | Write-Host
# Winlogbeat 9.x service data and logs under C:\Program Files\Winlogbeat-Data\Winlogbeat
$log = Get-ChildItem "$env:ProgramFiles\Winlogbeat-Data\Winlogbeat\logs" -File -Filter 'winlogbeat*' | Sort-Object LastWriteTime | Select-Object -Last 1
Write-Host "Log file: $($log.FullName)"
$lines = Get-Content $log.FullName | ForEach-Object { try { $_ | ConvertFrom-Json } catch { } }
$errs  = @($lines | Where-Object { $_.'log.level' -eq 'error' })
$warns = @($lines | Where-Object { $_.'log.level' -eq 'warn' })
Write-Host "Errors in log: $($errs.Count)   Warnings in log: $($warns.Count)"
$lines | Where-Object { $_.'log.level' -in 'error', 'warn' -or $_.message -match 'established|Connecting to|Starting|event log' } |
    Select-Object -Last 15 @{ n = 'time'; e = { $_.'@timestamp' } }, @{ n = 'level'; e = { $_.'log.level' } }, @{ n = 'message'; e = { Short $_.message } } |
    Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host

Stop-Transcript | Out-Null
