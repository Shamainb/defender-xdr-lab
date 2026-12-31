#Requires -Version 5.1
<#
  Switches three attack surface reduction (ASR) rules between Audit, Block and Off on the lab VM.
      .\Set-AsrMode.ps1 -Mode Audit      (how Harbourline's Finance group was set)
      .\Set-AsrMode.ps1 -Mode Block      (how the Operations group was set)
#>
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Audit', 'Block', 'Off')][string]$Mode)
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -notlike 'HL-*') { throw "Stopped: this computer is called '$env:COMPUTERNAME'. Use the lab VM, with a name that starts with HL-." }
$action = @{ Audit = 'AuditMode'; Block = 'Enabled'; Off = 'Disabled' }[$Mode]
$rules = [ordered]@{
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Block execution of potentially obfuscated scripts'
    'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'Block process creations originating from PSExec and WMI commands'
    'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = 'Block use of copied or impersonated system tools'
}
foreach ($id in $rules.Keys) {
    Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions $action
    Write-Host ("{0}: {1}" -f $Mode, $rules[$id])
}
