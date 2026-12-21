#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string]$FanControlDirectory,
    [Parameter(Mandatory)][ValidateSet('cpu','gpu','case')][string[]]$Channel,
    [string]$FanControlUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
)
$ErrorActionPreference = 'Stop'
$root = 'C:\ProgramData\FairyFanControl'
$agent = ([Security.Principal.NTAccount]'NT SERVICE\fairy-agent').Translate([Security.Principal.SecurityIdentifier])
$reader = ([Security.Principal.NTAccount]$FanControlUser).Translate([Security.Principal.SecurityIdentifier])
$admin = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'

function Set-FairyFanDirectory([string]$Path, [string]$AgentRights) {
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
    foreach ($entry in @(@($admin,'FullControl'),@($system,'FullControl'),@($reader,'ReadAndExecute'),@($agent,$AgentRights))) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $entry[0], [Security.AccessControl.FileSystemRights]$entry[1], $inherit,
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $security
}

$dll = Join-Path $PSScriptRoot 'FanControl.Fairy.dll'
if (!(Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'Build FanControl.Fairy.dll and place it beside this installer.' }
$pluginDir = Join-Path $FanControlDirectory 'Plugins'
if (!(Test-Path -LiteralPath (Join-Path $FanControlDirectory 'FanControl.exe') -PathType Leaf)) {
    throw 'Select the directory that contains FanControl.exe.'
}
Set-FairyFanDirectory $root 'ReadAndExecute'
Set-FairyFanDirectory (Join-Path $root 'requests') 'Modify'
$channelsFile = Join-Path $root 'channels.json'
if (Test-Path -LiteralPath $channelsFile) {
    $item = Get-Item -LiteralPath $channelsFile -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$channelsFile must be a regular file" }
}
$groups = @($Channel | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
[IO.File]::WriteAllText($channelsFile, (ConvertTo-Json -InputObject $groups -Compress))
New-Item -ItemType Directory -Path $pluginDir -Force | Out-Null
Copy-Item -LiteralPath $dll -Destination $pluginDir -Force
Write-Output 'Restart Fan Control and assign the Fairy minimum sensors to your fan curves before applying an override.'
