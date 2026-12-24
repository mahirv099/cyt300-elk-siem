# Clinic SIEM - DC01 step 4: advanced audit policy, PowerShell logging, Sysmon
# Run on DC01 as CLINIC\Administrator, after the dc01-pre-telemetry snapshot:
#   powershell -ExecutionPolicy Bypass -File "\\vmware-host\Shared Folders\dc01-share\dc01-step4-audit-sysmon.ps1"
# Safe to re-run: settings are set (not appended); Sysmon is installed once, later runs only update its config.
# Transcript: C:\clinic\step4-transcript.txt

$ErrorActionPreference = 'Stop'
$share = '\\vmware-host\Shared Folders\dc01-share'
$work  = 'C:\clinic'

function Section([string]$t) { Write-Host ''; Write-Host "=== $t ===" -ForegroundColor Cyan }
function Field([string]$msg, [string]$name) {
    if ($msg -match "(?m)^\s*$([regex]::Escape($name)):\s*(.*?)\s*$") { return $Matches[1] }
    return '-'
}

New-Item -ItemType Directory -Path $work -Force | Out-Null
Start-Transcript -Path "$work\step4-transcript.txt" -Force | Out-Null

Section '1. Copy install files from the share to C:\clinic'
foreach ($f in 'Sysmon.zip', 'sysmonconfig-export.xml') {
    Copy-Item -Path (Join-Path $share $f) -Destination $work -Force
}
Get-ChildItem $work -File | Unblock-File
Get-ChildItem $work -File | Format-Table Name, Length -AutoSize | Out-String | Write-Host

Section '2. Advanced audit policy (Security log)'
# Subcategory settings must win over the legacy category settings in the Default Domain Controllers Policy.
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name SCENoApplyLegacyAuditPolicy -Value 1 -Type DWord
# s = success, f = failure. Feeds UC-02/05 (logons), UC-06 (4720 -> 4728), UC-07 (4769), UC-08 (4688), UC-09 (4698).
$audit = [ordered]@{
    'Credential Validation'              = 'sf'
    'Kerberos Authentication Service'    = 'sf'
    'Kerberos Service Ticket Operations' = 'sf'
    'Logon'                              = 'sf'
    'Logoff'                             = 's'
    'Special Logon'                      = 's'
    'Account Lockout'                    = 'sf'
    'User Account Management'            = 'sf'
    'Security Group Management'          = 'sf'
    'Computer Account Management'        = 's'
    'Process Creation'                   = 's'
    'Audit Policy Change'                = 'sf'
    'Directory Service Changes'          = 's'
    'Other Object Access Events'         = 'sf'
}
foreach ($k in $audit.Keys) {
    $s  = if ($audit[$k] -match 's') { 'enable' } else { 'disable' }
    $fl = if ($audit[$k] -match 'f') { 'enable' } else { 'disable' }
    auditpol /set /subcategory:"$k" /success:$s /failure:$fl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed for '$k' (exit $LASTEXITCODE)" }
}
Write-Host "Set $($audit.Count) subcategories."

Section '3. Command line in 4688, PowerShell script block logging (4104), log sizes'
$cmdKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
if (-not (Test-Path $cmdKey)) { New-Item -Path $cmdKey -Force | Out-Null }
Set-ItemProperty -Path $cmdKey -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord
$sblKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
if (-not (Test-Path $sblKey)) { New-Item -Path $sblKey -Force | Out-Null }
Set-ItemProperty -Path $sblKey -Name EnableScriptBlockLogging -Value 1 -Type DWord
wevtutil sl Security /ms:268435456
wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:67108864
Write-Host 'Command-line auditing on; script block logging on; Security log 256 MB; PowerShell/Operational 64 MB.'

Section '4. Sysmon with the SwiftOnSecurity config'
Expand-Archive -Path "$work\Sysmon.zip" -DestinationPath "$work\sysmon" -Force
$sm = "$work\sysmon\Sysmon64.exe"
Write-Host ('Sysmon64.exe version ' + (Get-Item $sm).VersionInfo.FileVersion)
if (Get-Service -Name Sysmon64 -ErrorAction SilentlyContinue) {
    Write-Host 'Sysmon64 already installed: updating its configuration.'
    & $sm -c "$work\sysmonconfig-export.xml"
} else {
    & $sm -accepteula -i "$work\sysmonconfig-export.xml"
}

Section '5. Group Policy refresh, then the audit policy read back'
gpupdate /target:computer /force | Out-Null
auditpol /get /subcategory:"$($audit.Keys -join ',')"

Section '6. Test events (new processes pick up the new settings)'
$tag = 'clinic-telemetry-test-' + (Get-Date -Format 'HHmmss')
cmd.exe /c "echo $tag" | Out-Null
powershell.exe -NoProfile -Command "Write-Output '$tag'" | Out-Null
Start-Sleep -Seconds 5
Write-Host "Test tag: $tag"

Section 'VERIFICATION  (screenshot M4-22 from here down)'
Write-Host 'Mahir Vahora'
Get-Date | Out-String | Write-Host
Write-Host "Host: $env:COMPUTERNAME.$env:USERDNSDOMAIN"
Get-Service -Name Sysmon64 | Format-Table Name, Status, StartType -AutoSize | Out-String | Write-Host

$since = (Get-Date).AddMinutes(-5)
$sys1 = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match [regex]::Escape($tag) } | Select-Object -First 1
$sec  = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match [regex]::Escape($tag) } | Select-Object -First 1
$sbl  = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $since } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match [regex]::Escape($tag) } | Select-Object -First 1

$rows = @(
    [pscustomobject]@{ Check = 'Sysmon 1 process create';         Found = [bool]$sys1; Time = $(if ($sys1) { $sys1.TimeCreated } else { '-' }); CommandLine = $(if ($sys1) { Field $sys1.Message 'CommandLine' } else { '-' }) }
    [pscustomobject]@{ Check = 'Security 4688 with command line'; Found = [bool]$sec;  Time = $(if ($sec)  { $sec.TimeCreated }  else { '-' }); CommandLine = $(if ($sec)  { Field $sec.Message 'Process Command Line' } else { '-' }) }
    [pscustomobject]@{ Check = 'PowerShell 4104 script block';    Found = [bool]$sbl;  Time = $(if ($sbl)  { $sbl.TimeCreated }  else { '-' }); CommandLine = $(if ($sbl)  { "Write-Output '$tag'" } else { '-' }) }
)
$rows | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host

Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational', 'Security', 'Microsoft-Windows-PowerShell/Operational' |
    Format-Table LogName, RecordCount, @{ n = 'MaxSizeMB'; e = { [int]($_.MaximumSizeInBytes / 1MB) } } -AutoSize | Out-String | Write-Host

Stop-Transcript | Out-Null
