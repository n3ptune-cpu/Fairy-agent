#Requires -RunAsAdministrator
param([string]$DesktopUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name)
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'fairy-tray.ps1'
if (!(Test-Path -LiteralPath $source -PathType Leaf)) {
    throw 'Put fairy-tray.ps1 from the same verified release next to this installer.'
}
$root = 'C:\ProgramData\FairyDesktop'
Get-Service fairy-agent | Out-Null
$user = ([Security.Principal.NTAccount]$DesktopUser).Translate([Security.Principal.SecurityIdentifier])
$svc = ([Security.Principal.NTAccount]'NT SERVICE\fairy-agent').Translate([Security.Principal.SecurityIdentifier])
$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
function New-FairyFolder([string]$Path, [string]$UserRights, [string]$AgentRights) {
    $created = !(Test-Path -LiteralPath $Path)
    if ($created) { New-Item -ItemType Directory -Path $Path | Out-Null }
    $item = Get-Item -LiteralPath $Path -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "$Path must be a regular directory"
    }
    $acl = Get-Acl -LiteralPath $Path
    if (!$created -and $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $admin.Value,$system.Value) {
        throw "$Path must be owned by SYSTEM or Administrators"
    }
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetOwner($admin)
    $security.SetAccessRuleProtection($true,$false)
    foreach ($entry in @(@($admin,'FullControl'),@($system,'FullControl'),@($user,$UserRights),@($svc,$AgentRights))) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $entry[0], [Security.AccessControl.FileSystemRights]$entry[1], $inherit,
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $security
}
New-FairyFolder $root 'ReadAndExecute' 'ReadAndExecute'
New-FairyFolder "$root\inbox" 'ReadAndExecute' 'Modify'
New-FairyFolder "$root\consent" 'Modify' 'ReadAndExecute'

$destination = Join-Path $root 'fairy-tray.ps1'
if (Test-Path -LiteralPath $destination) {
    $item = Get-Item -LiteralPath $destination -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$destination must be a regular file" }
}
# Replace the file so it inherits the locked-down ACL even after an older install.
$tmp = Join-Path $root ([IO.Path]::GetRandomFileName())
try {
    Copy-Item -LiteralPath $source -Destination $tmp
    if (Test-Path -LiteralPath $destination) {
        & "$env:SystemRoot\System32\icacls.exe" $destination /reset | Out-Null
        if ($LASTEXITCODE) { throw 'Unable to reset tray script permissions' }
        [IO.File]::Replace($tmp, $destination, [NullString]::Value)
    } else {
        Move-Item -LiteralPath $tmp -Destination $destination
    }
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
}

# Start at sign-in for the desktop user, without changing the machine's script policy.
$profileDir = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$($user.Value)").ProfileImagePath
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
