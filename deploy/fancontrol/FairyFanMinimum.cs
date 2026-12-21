using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using FanControl.Plugins;

namespace FanControl.Fairy;

public sealed class FairyFanMinimum : IPlugin2
{
    internal const string Root = @"C:\ProgramData\FairyFanControl";
    private readonly List<MinimumSensor> sensors = new();

    public string Name => "Fairy Fan Minimum";
    public void Initialize() { }

    public void Load(IPluginSensorsContainer container)
    {
        sensors.Clear();
        foreach (var group in new[] { "cpu", "gpu", "case" })
        {
            var sensor = new MinimumSensor(group);
            sensors.Add(sensor);
            container.TempSensors.Add(sensor);
        }
    }

    public void Update()
    {
        var channels = JsonInput.Read<string[]>(Path.Combine(Root, "channels.json"));
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        foreach (var sensor in sensors)
            sensor.UpdateMinimum(channels, now);
    }

    public void Close() => sensors.Clear();
}

internal sealed class MinimumSensor(string group) : IPluginSensor
{
    public string Id => $"Fairy/Minimum/{group}";
    public string Name => $"Fairy {group.ToUpperInvariant()} minimum";
    public float? Value { get; private set; } = 0;
    public void Update() { } // IPlugin2 updates all sensors together.

    public void UpdateMinimum(string[]? channels, long now)
    {
        var lease = channels != null && Array.IndexOf(channels, group) >= 0
            ? JsonInput.Read<Lease>(Path.Combine(FairyFanMinimum.Root, "requests", group + ".json"))
            : null;
        Value = EffectiveMinimum(lease, now);
    }

    internal static int EffectiveMinimum(Lease? lease, long now) =>
        lease is { percent: > 0 and <= 100, issued: > 0 }
        && lease.issued <= now && now < lease.expires && lease.expires - lease.issued <= 300
        ? lease.percent : 0;
}

internal sealed record Lease(int percent, long issued, long expires);

internal static class JsonInput
{
    public static T? Read<T>(string path) where T : class
    {
        try
        {
            using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            Span<byte> data = stackalloc byte[1025];
            var count = stream.ReadAtLeast(data, data.Length, throwOnEndOfStream: false);
            return count > 1024 ? null : JsonSerializer.Deserialize<T>(data[..count]);
        }
        catch (IOException) { return null; }
        catch (UnauthorizedAccessException) { return null; }
        catch (JsonException) { return null; }
    }
}
