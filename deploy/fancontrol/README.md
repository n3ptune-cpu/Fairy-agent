# Fairy minimum speeds for Fan Control

This optional plugin targets the .NET 10 edition of Rem0o Fan Control. It adds
CPU, GPU and Case minimum-speed sensors. Each request expires after five minutes.
Clearing a minimum takes it back to zero so the local temperature curve runs
the fan on its own.

Build with the .NET 10 SDK and the plugin API DLL from the installed Fan Control
release:

```powershell
dotnet build .\FanControl.Fairy.csproj -c Release "-p:FanControlSdk=C:\Path\To\FanControl\FanControl.Plugins.dll"
```

Copy the resulting `FanControl.Fairy.dll` next to `install.ps1`. Run the installer
as administrator with the Fan Control installation directory and the groups you
intend to use. For example, `./install.ps1 -FanControlDirectory 'C:\Tools\FanControl' -Channel case`.
If Fan Control runs as a service, specify that service's account as
`-FanControlUser` so it can read the requests. Restart Fan Control.

In Fan Control, create a Linear curve using the corresponding Fairy sensor.
Map sensor values 0 to 100 to fan values 0% to 100%. Use a **Max** Mix curve
combining that curve with the fan's existing temperature curve. Assign the
Mix curve to the fan. Do this for each group you enabled. The existing cooling
curve, minimum and other safety settings must remain in effect. Test one fan
group through its full range in Fan Control before using the panel.

The panel reports the last minimum requested through Fairy. Fan Control
determines actual duty, and the usual agent sensors report RPM where available.
A missing, invalid or expired request contributes zero to the Max curve.
The setup requires a Fairy agent with a control token and its Pocket ID approval
trust configured. Set a minimum of 0% to clear it immediately.
