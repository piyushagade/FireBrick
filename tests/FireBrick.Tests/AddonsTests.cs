using System.Net;
using FireBrick.Core.Engine;
using FireBrick.Core.Models;
using Xunit;

namespace FireBrick.Tests;

public class AddonsTests
{
    [Fact]
    public void ScheduledRuleEngine_EvaluatesDaytimeAndOvernightWindows()
    {
        var daytime = new ScheduledRuleDto
        {
            Enabled = true,
            StartTime = "09:00",
            EndTime = "17:00",
            Days = [DayOfWeek.Monday]
        };

        var monNoon = new DateTime(2026, 11, 23, 12, 0, 0); // Monday
        var monEvening = new DateTime(2026, 11, 23, 20, 0, 0);
        var tueNoon = new DateTime(2026, 11, 24, 12, 0, 0); // Tuesday

        Assert.True(ScheduledRuleEngine.IsScheduleActiveAt(daytime, monNoon));
        Assert.False(ScheduledRuleEngine.IsScheduleActiveAt(daytime, monEvening));
        Assert.False(ScheduledRuleEngine.IsScheduleActiveAt(daytime, tueNoon));

        var overnight = new ScheduledRuleDto
        {
            Enabled = true,
            StartTime = "22:00",
            EndTime = "06:00",
            Days = []
        };
        Assert.True(ScheduledRuleEngine.IsScheduleActiveAt(overnight, new DateTime(2026, 11, 23, 23, 30, 0)));
        Assert.True(ScheduledRuleEngine.IsScheduleActiveAt(overnight, new DateTime(2026, 11, 23, 4, 0, 0)));
        Assert.False(ScheduledRuleEngine.IsScheduleActiveAt(overnight, new DateTime(2026, 11, 23, 14, 0, 0)));
    }

    [Fact]
    public void OfflineGeoIpEngine_LoadsCsvAndBinarySearchesRanges()
    {
        var tempCsv = Path.Combine(Path.GetTempPath(), $"geoip_{Guid.NewGuid():N}.csv");
        try
        {
            File.WriteAllLines(tempCsv,
            [
                "1.0.0.0,1.0.0.255,AU",
                "8.8.8.0,8.8.8.255,US",
                "91.108.4.0,91.108.7.255,NL"
            ]);

            var engine = new OfflineGeoIpEngine(tempCsv);
            Assert.True(engine.IsInstalled);
            Assert.Equal(3, engine.RangeCount);

            Assert.True(engine.TryLookupCountry("8.8.8.8", out var cc1));
            Assert.Equal("US", cc1);

            Assert.True(engine.TryLookupCountry("1.0.0.1", out var cc2));
            Assert.Equal("AU", cc2);

            Assert.False(engine.TryLookupCountry("203.0.113.5", out _));
        }
        finally
        {
            if (File.Exists(tempCsv)) File.Delete(tempCsv);
        }
    }

    [Fact]
    public void OfflineGeoIpEngine_ConvertsRangeToCidrs()
    {
        uint start = OfflineGeoIpEngine.IpToUInt32(IPAddress.Parse("192.0.2.0"));
        uint end = OfflineGeoIpEngine.IpToUInt32(IPAddress.Parse("192.0.2.255"));
        var cidrs = OfflineGeoIpEngine.RangeToCidrs(start, end).ToList();
        Assert.Single(cidrs);
        Assert.Equal("192.0.2.0/24", cidrs[0]);
    }

    [Fact]
    public void LanMonitorEngine_SeedsFirstScanAsTrustedAndFlagsNewUnknownDevices()
    {
        var known = new List<LanDeviceDto>();
        LanMonitorEngine.ReconcileDevices(known,
        [
            ("192.168.1.1", "AA:BB:CC:DD:EE:01", "192.168.1.10")
        ]);
        Assert.Single(known);
        Assert.True(known[0].IsTrusted);
        Assert.False(known[0].IsNewAlert);

        LanMonitorEngine.ReconcileDevices(known,
        [
            ("192.168.1.1", "AA:BB:CC:DD:EE:01", "192.168.1.10"),
            ("192.168.1.99", "AA:BB:CC:DD:EE:99", "192.168.1.10")
        ]);
        Assert.Equal(2, known.Count);
        var newcomer = known.First(d => d.MacAddress == "AA:BB:CC:DD:EE:99");
        Assert.False(newcomer.IsTrusted);
        Assert.True(newcomer.IsNewAlert);
    }
}
