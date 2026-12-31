#Requires -Version 5.1
<# Removes everything that Start-LabSimulation.ps1 made. Run as administrator:  .\Reset-Lab.ps1 -ThisIsMyLabVM #>
[CmdletBinding()]
param([switch]$ThisIsMyLabVM)
if (-not $ThisIsMyLabVM) { throw 'Stopped: add -ThisIsMyLabVM to confirm that this is your lab virtual machine.' }
if ($env:COMPUTERNAME -notlike 'HL-*') { throw "Stopped: this computer is called '$env:COMPUTERNAME', which is not a lab name (HL-...)." }
$ErrorActionPreference = 'Continue'
schtasks.exe /delete /tn 'DocSync Update' /f 2>$null
Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'DocSync' -ErrorAction SilentlyContinue
if (Get-LocalUser -Name 'svc_backup2' -ErrorAction SilentlyContinue) { Remove-LocalUser -Name 'svc_backup2' }
Remove-Item -Path (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Invoice_INV-20871.pdf.lnk') -ErrorAction SilentlyContinue
Set-MpPreference -DisableRealtimeMonitoring $false
Remove-Item -LiteralPath 'C:\HarbourlineLab' -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'The lab VM is clean. Attack surface reduction rules are unchanged: use Set-AsrMode.ps1 -Mode Off to switch them off.'
