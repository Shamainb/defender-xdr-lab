#Requires -Version 5.1
<#
  Harbourline lab: harmless copies of the attacker's steps, to create real telemetry in Defender for Endpoint.
  Run ONLY on your lab virtual machine, in PowerShell opened as administrator:
      .\Start-LabSimulation.ps1 -ThisIsMyLabVM
  It does not steal passwords, delete backups, encrypt files or contact an attacker.
  Every step is written to C:\HarbourlineLab\answer-log.csv. Undo everything with .\Reset-Lab.ps1 -ThisIsMyLabVM
#>
[CmdletBinding()]
param([switch]$ThisIsMyLabVM, [switch]$SkipBeacon)
$ErrorActionPreference = 'Stop'

# --- Safety checks ---
if (-not $ThisIsMyLabVM) { throw 'Stopped: add -ThisIsMyLabVM to confirm that this is your lab virtual machine.' }
if ($env:COMPUTERNAME -notlike 'HL-*') { throw "Stopped: this computer is called '$env:COMPUTERNAME'. Rename the lab VM so that it starts with HL- (for example HL-FIN-LT07)." }
$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.PartOfDomain) { throw 'Stopped: this computer belongs to a domain. Use a standalone lab VM.' }
if ("$($cs.Manufacturer) $($cs.Model)" -notmatch 'Virtual|VMware|QEMU|innotek|Parallels|Xen') { throw 'Stopped: this does not look like a virtual machine.' }
$me = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Stopped: open PowerShell as administrator.' }

$Lab = 'C:\HarbourlineLab'
New-Item -ItemType Directory -Path $Lab -Force | Out-Null
$Log = Join-Path $Lab 'answer-log.csv'
function Step {
    param([string]$Name, [string]$Technique, [scriptblock]$Do)
    $result = 'Done'
    try { & $Do | Out-Null } catch { $result = "Stopped or blocked: $($_.Exception.Message)" }
    [pscustomobject]@{ TimeUtc = (Get-Date).ToUniversalTime().ToString('s'); Step = $Name; Technique = $Technique; Result = $result } |
        Export-Csv -Path $Log -Append -NoTypeInformation
    Write-Host ("{0}: {1}" -f $Name, $result)
}

Step 'Fake invoice shortcut placed on the desktop' 'T1204.002' {
    $code = "Set-Content -Path '$Lab\stage1.txt' -Value 'Harbourline lab: harmless stage 1'"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $desktop = [Environment]::GetFolderPath('Desktop')
    $lnk = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $desktop 'Invoice_INV-20871.pdf.lnk'))
    $lnk.TargetPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $lnk.Arguments = "-w hidden -nop -enc $enc"
    $lnk.Save()
}
Step 'Scheduled task DocSync Update' 'T1053.005' {
    schtasks.exe /create /tn 'DocSync Update' /tr 'cmd.exe /c exit' /sc hourly /f
    if ($LASTEXITCODE) { throw "schtasks returned $LASTEXITCODE" }
}
Step 'Run key DocSync' 'T1547.001' {
    New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'DocSync' -Value 'cmd.exe /c exit' -Force
}
Step 'Discovery commands' 'T1033, T1069' {
    whoami.exe /groups
    net.exe localgroup Administrators
    net.exe user
    vssadmin.exe list shadows
}
Step 'New local administrator svc_backup2 (disabled straight away)' 'T1136.001' {
    $chars = [char[]]((48..57) + (65..90) + (97..122))
    $secret = ConvertTo-SecureString (('Aa1!' + (-join (1..24 | ForEach-Object { $chars | Get-Random })))) -AsPlainText -Force
    New-LocalUser -Name 'svc_backup2' -Password $secret -Description 'Harbourline lab account'
    Disable-LocalUser -Name 'svc_backup2'
    Add-LocalGroupMember -SID 'S-1-5-32-544' -Member 'svc_backup2'
}
Step 'Attempt to turn off real-time protection' 'T1562.001' {
    if (-not (Get-MpComputerStatus).IsTamperProtected) { throw 'skipped, because tamper protection is off and this would really switch protection off' }
    Set-MpPreference -DisableRealtimeMonitoring $true
}
Step 'Dummy finance files collected into an archive' 'T1560.001' {
    $share = Join-Path $Lab 'Finance'
    New-Item -ItemType Directory -Path $share -Force
    1..20 | ForEach-Object { Set-Content -Path (Join-Path $share "Supplier payment $_.txt") -Value "Invented record $_" }
    Compress-Archive -Path "$share\*" -DestinationPath (Join-Path $Lab 'q4.zip') -Force
}
Step 'EICAR antivirus test file' 'Antivirus test' {
    $e = 'X5O!P%@AP[4\PZX54(P^)7CC)7}' + '$EICAR-STANDARD-' + 'ANTIVIRUS-TEST-FILE!' + '$H+H*'
    [IO.File]::WriteAllText((Join-Path $Lab 'DocSyncHelper.txt'), $e)
}
if (-not $SkipBeacon) {
    Step 'Regular calls to example.com (10 calls, about 5 minutes)' 'T1071.001' {
        1..10 | ForEach-Object {
            try { Invoke-WebRequest -Uri 'https://example.com/' -UseBasicParsing -TimeoutSec 10 } catch { Write-Verbose "$_" }
            if ($_ -lt 10) { Start-Sleep -Seconds 30 }
        }
    }
}
Write-Host "`nNow open 'Invoice_INV-20871.pdf' on the desktop, as Priya did. It only writes a small text file."
Write-Host "Then investigate in https://security.microsoft.com BEFORE you open $Log, which is the answer sheet."
