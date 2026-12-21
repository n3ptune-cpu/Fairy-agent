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
$menu.BackColor = [Drawing.ColorTranslator]::FromHtml('#0a0a0a')
$menu.ForeColor = [Drawing.Color]::White
$menu.RenderMode = 'System'
$statusLine = $menu.Items.Add('Fairy Agent')
$statusLine.Enabled = $false
$toggle = $menu.Items.Add('Stop agent')
$notify = $menu.Items.Add('Allow desktop notifications')
$notify.CheckOnClick = $true
$notify.Checked = 1 -eq (Get-ItemPropertyValue $preference Enabled -ErrorAction SilentlyContinue)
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
    $link.TargetPath = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $link.Arguments = '-NoProfile -STA -WindowStyle Hidden -File "C:\ProgramData\FairyDesktop\fairy-tray.ps1"'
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
$seen = @{}
$script:since = [DateTime]::UtcNow
function Update-FairyTray {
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
                $tray.ShowBalloonTip(8000,'Fairy | Administrator message',[string]$msg.message,0)
            }
        } catch { continue }
    }
    foreach ($key in @($seen.Keys)) { if ($seen[$key] -lt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) { $seen.Remove($key) } }
}
$notify.add_Click({
    $script:since = [DateTime]::UtcNow
    New-Item -Path $preference -Force | Out-Null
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
    Remove-Item -LiteralPath $consent -ErrorAction SilentlyContinue
}
