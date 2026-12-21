#Requires -RunAsAdministrator
param([string]$DesktopUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name)
$ErrorActionPreference = 'Stop'
$root = 'C:\ProgramData\FairyDesktop'
Get-Service fairy-agent | Out-Null
$user = '*' + ([Security.Principal.NTAccount]$DesktopUser).Translate([Security.Principal.SecurityIdentifier]).Value
$svc = '*' + ([Security.Principal.NTAccount]'NT SERVICE\fairy-agent').Translate([Security.Principal.SecurityIdentifier]).Value
function New-FairyFolder($path,$userRight,$agentRight) {
    if (Test-Path -LiteralPath $path) {
        # Reuse only a folder an administrator made, never one planted by another account.
        $owner = (Get-Acl -LiteralPath $path).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($owner -notin 'S-1-5-18','S-1-5-32-544') { throw "$path is not owned by Administrators. Remove it and run again." }
    } else {
        New-Item -ItemType Directory -Path $path | Out-Null
    }
    & "$env:SystemRoot\System32\icacls.exe" $path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "$userRight" "$agentRight"
    if ($LASTEXITCODE) { throw 'Unable to set desktop folder permissions' }
}
New-FairyFolder $root "$($user):(OI)(CI)RX" "$($svc):(OI)(CI)RX"
New-FairyFolder "$root\inbox" "$($user):(OI)(CI)RX" "$($svc):(OI)(CI)M"
New-FairyFolder "$root\consent" "$($user):(OI)(CI)M" "$($svc):(OI)(CI)RX"

$source = "$PSScriptRoot\fairy-tray.ps1"
if (Test-Path -LiteralPath $source) {
    Copy-Item -LiteralPath $source -Destination $root -Force
} else {
    Invoke-WebRequest 'https://github.com/n3ptune-cpu/Fairy-agent/releases/latest/download/fairy-tray.ps1' -OutFile "$root\fairy-tray.ps1" -UseBasicParsing
}

# Start at sign-in for the desktop user, without changing the machine's script policy.
$profileDir = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($user.TrimStart('*'))").ProfileImagePath
$startup = Join-Path $profileDir 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\Fairy Agent.lnk'
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($startup)
$link.TargetPath = "$env:SystemRoot\System32\conhost.exe"
$link.Arguments = "--headless $env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" + ' -NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\ProgramData\FairyDesktop\fairy-tray.ps1"'
$link.Save()

# Replace a running tray. Explorer starts the new one without administrator rights.
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
    Where-Object { $_.CommandLine -like '*FairyDesktop\fairy-tray.ps1*' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
if ($DesktopUser -eq [Security.Principal.WindowsIdentity]::GetCurrent().Name) {
    & "$env:SystemRoot\explorer.exe" $startup
    Write-Output 'Desktop tray installed and started.'
} else {
    Write-Output 'Desktop tray installed. It starts when that user next signs in.'
}
