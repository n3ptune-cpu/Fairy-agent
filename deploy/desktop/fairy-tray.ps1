# Run in the interactive user's session, never as the agent service.
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$root = 'C:\ProgramData\FairyDesktop'
$consent = Join-Path $root 'consent\enabled'
$preference = 'HKCU:\Software\FairyDesktop'
$created = $false
$instance = [Threading.Mutex]::new($true, "Local\FairyDesktopTray", [ref]$created)
if (!$created) { exit }
$tray = New-Object Windows.Forms.NotifyIcon
$menu = New-Object Windows.Forms.ContextMenuStrip
$menu.RenderMode = 'System'
$statusLine = $menu.Items.Add('Fairy Agent')
$statusLine.Enabled = $false
$toggle = $menu.Items.Add('Stop agent')
$notify = $menu.Items.Add('Allow desktop notifications')
$notify.CheckOnClick = $true
$notify.Checked = 1 -eq (Get-ItemPropertyValue $preference Enabled -ErrorAction SilentlyContinue)
$lockConsent = Join-Path $root 'consent\allow-lock'
$allowLock = $menu.Items.Add('Allow remote lock')
$allowLock.CheckOnClick = $true
$allowLock.Checked = 1 -eq (Get-ItemPropertyValue $preference AllowLock -ErrorAction SilentlyContinue)
$script:lockSince = [DateTime]::UtcNow
$seenLocks = @{}
$login = $menu.Items.Add('Start tray at sign-in')
$login.CheckOnClick = $true
$startup = Join-Path ([Environment]::GetFolderPath('Startup')) 'Fairy Agent.lnk'
$login.Checked = Test-Path -LiteralPath $startup
$login.add_Click({
    if (!$login.Checked) {
        Remove-Item -LiteralPath $startup -ErrorAction SilentlyContinue
        return
    }
    $link = (New-Object -ComObject WScript.Shell).CreateShortcut($startup)
    $link.TargetPath = "$env:SystemRoot\System32\conhost.exe"
    $link.Arguments = "--headless $env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" + ' -NoProfile -STA -WindowStyle Hidden -ExecutionPolicy Bypass -File "C:\ProgramData\FairyDesktop\fairy-tray.ps1"'
    $link.Save()
})
$quit = $menu.Items.Add('Exit tray')
$tray.ContextMenuStrip = $menu
$bitmap = New-Object Drawing.Bitmap 32,32
$graphics = [Drawing.Graphics]::FromImage($bitmap)
$graphics.Clear([Drawing.ColorTranslator]::FromHtml('#7aa2ff'))
$font = [Drawing.Font]::new('Segoe UI',18,[Drawing.FontStyle]::Bold)
$graphics.DrawString('F',$font,[Drawing.Brushes]::Black,4,0)
$graphics.Dispose()
$font.Dispose()
$tray.Icon = [Drawing.Icon]::FromHandle($bitmap.GetHicon())
$bitmap.Dispose()
$tray.Visible = $true
# Use a per-user Windows notification identity for the interactive tray.
$notificationAppId = 'Fairy.Agent.Desktop'
$notificationKey = "HKCU:\Software\Classes\AppUserModelId\$notificationAppId"
$script:toastNotifier = $null
function Show-FairyNotification([string]$message) {
    if (!$script:toastNotifier) {
        if (!(Test-Path -LiteralPath $notificationKey)) { New-Item -Path $notificationKey -Force -ErrorAction Stop | Out-Null }
        New-ItemProperty -LiteralPath $notificationKey -Name DisplayName -Value 'Fairy Agent' -PropertyType String -Force -ErrorAction Stop | Out-Null
        $manager = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime]
        $script:toastNotifier = $manager::CreateToastNotifier($notificationAppId)
    }
    $xml = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType=WindowsRuntime]::new()
    $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>Administrator message</text><text/></binding></visual></toast>')
    $body = $xml.GetElementsByTagName('text').Item(1)
    [void]$body.AppendChild($xml.CreateTextNode($message))
    $toast = [Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType=WindowsRuntime]::new($xml)
    $script:toastNotifier.Show($toast)
}

$seen = @{}
$script:since = [DateTime]::UtcNow
function Update-FairyLock {
    if (!$allowLock.Checked) { return }
    try {
        if (!('Fairy.DesktopLock' -as [type])) {
            Add-Type -Namespace Fairy -Name DesktopLock -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("user32.dll")]
[return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
public static extern bool LockWorkStation();
"@ -ErrorAction Stop
        }
        [IO.File]::WriteAllText($lockConsent, 'on')
        $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        foreach ($item in Get-ChildItem -LiteralPath "$root\inbox" -Filter 'lock-*.tmp.json' -File -ErrorAction Stop) {
            if ($seenLocks.ContainsKey($item.Name) -or $item.LastWriteTimeUtc -lt $script:lockSince -or $item.Length -gt 4096) { continue }
            $msg = [IO.File]::ReadAllText($item.FullName) | ConvertFrom-Json -ErrorAction Stop
            if ($msg.expires -gt $now) {
                $seenLocks[$item.Name] = $msg.expires
                [void][Fairy.DesktopLock]::LockWorkStation()
            }
        }
        foreach ($key in @($seenLocks.Keys)) { if ($seenLocks[$key] -lt $now) { $seenLocks.Remove($key) } }
    } catch { Remove-Item -LiteralPath $lockConsent -ErrorAction SilentlyContinue }
}

$allowLock.add_Click({
    $script:lockSince = [DateTime]::UtcNow
    if (!(Test-Path -LiteralPath $preference)) { New-Item -Path $preference -Force | Out-Null }
    New-ItemProperty $preference -Name AllowLock -PropertyType DWord -Value ([int]$allowLock.Checked) -Force | Out-Null
    if (!$allowLock.Checked) { Remove-Item -LiteralPath $lockConsent -ErrorAction SilentlyContinue }
    Update-FairyLock
})

function Update-FairyTray {
    Update-FairyLock
    $svc = Get-Service -Name fairy-agent -ErrorAction SilentlyContinue
    $state = if ($svc) { [string]$svc.Status } else { 'Not installed' }
    $tray.Text = "Fairy Agent - $state"
    $statusLine.Text = $tray.Text
    $toggle.Enabled = $state -in @('Running','Stopped')
    $toggle.Text = if ($state -eq 'Running') {'Stop agent'} else {'Start agent'}
    if (!$notify.Checked) { return }
    try {
        [IO.File]::WriteAllText($consent,'on')
    } catch { $notify.Checked = $false; $tray.ShowBalloonTip(5000,'Fairy Agent','Desktop inbox unavailable. Run desktop setup.',0); return }
    foreach ($item in Get-ChildItem -LiteralPath "$root\inbox" -Filter 'notice-*.tmp.json' -File -ErrorAction SilentlyContinue) {
        if ($seen.ContainsKey($item.Name) -or $item.LastWriteTimeUtc -lt $script:since -or $item.Length -gt 4096) { continue }
        try {
            $msg = [IO.File]::ReadAllText($item.FullName) | ConvertFrom-Json -ErrorAction Stop
            $seen[$item.Name] = $msg.expires
            if ($msg.expires -gt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) {
                try { Show-FairyNotification ([string]$msg.message) }
                catch { $tray.ShowBalloonTip(8000,'Fairy | Administrator message',[string]$msg.message,0) }
            }
        } catch { continue }
    }
    foreach ($key in @($seen.Keys)) { if ($seen[$key] -lt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) { $seen.Remove($key) } }
}
$notify.add_Click({
    $script:since = [DateTime]::UtcNow
    if (!(Test-Path -LiteralPath $preference)) { New-Item -Path $preference -Force | Out-Null }
    New-ItemProperty $preference -Name Enabled -PropertyType DWord -Value ([int]$notify.Checked) -Force | Out-Null
    if (!$notify.Checked) { Remove-Item -LiteralPath $consent -ErrorAction SilentlyContinue }
    Update-FairyTray
})
$toggle.add_Click({
    $action = if ($toggle.Text -eq 'Stop agent') {'stop'} else {'start'}
    try { Start-Process -FilePath "$env:SystemRoot\System32\sc.exe" -ArgumentList $action,'fairy-agent' -Verb RunAs -WindowStyle Hidden -ErrorAction Stop }
    catch { $tray.ShowBalloonTip(4000,'Fairy Agent','Service action cancelled or refused.',0) }
})
$quit.add_Click({ [Windows.Forms.Application]::Exit() })
$timer = New-Object Windows.Forms.Timer
$timer.Interval = 3000
$timer.add_Tick({ Update-FairyTray })
try {
    Update-FairyTray
    $timer.Start()
    [Windows.Forms.Application]::Run()
} finally {
    $timer.Dispose()
    $instance.Dispose()
    $tray.Dispose()
    Remove-Item -LiteralPath $lockConsent -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $consent -ErrorAction SilentlyContinue
}
