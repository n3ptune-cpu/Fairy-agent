#Requires -RunAsAdministrator
param([string]$DesktopUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name)
$ErrorActionPreference = 'Stop'
$root = 'C:\ProgramData\FairyDesktop'
Get-Service fairy-agent | Out-Null
$user = '*' + ([Security.Principal.NTAccount]$DesktopUser).Translate([Security.Principal.SecurityIdentifier]).Value
$svc = '*' + ([Security.Principal.NTAccount]'NT SERVICE\fairy-agent').Translate([Security.Principal.SecurityIdentifier]).Value
function New-FairyFolder($path,$userRight,$agentRight) {
    New-Item -ItemType Directory -Path $path | Out-Null
    & "$env:SystemRoot\System32\icacls.exe" $path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "$userRight" "$agentRight"
    if ($LASTEXITCODE) { throw 'Unable to set desktop folder permissions' }
}
New-FairyFolder $root "$($user):(OI)(CI)RX" "$($svc):(OI)(CI)RX"
New-FairyFolder "$root\inbox" "$($user):(OI)(CI)RX" "$($svc):(OI)(CI)M"
New-FairyFolder "$root\consent" "$($user):(OI)(CI)M" "$($svc):(OI)(CI)RX"
Copy-Item -LiteralPath "$PSScriptRoot\fairy-tray.ps1" -Destination $root
Write-Output 'Desktop inbox installed. Start the tray as the desktop user.'
