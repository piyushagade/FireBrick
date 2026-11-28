using FireBrick.Core.Models;

namespace FireBrick.Core.Engine;

/// <summary>
/// Evaluates recurring time-of-day / day-of-week firewall rules and applies/removes
/// managed "FireBrick Schedule: &lt;Id&gt;" Windows Defender Firewall rules.
/// </summary>
public sealed class ScheduledRuleEngine
{
    public const string RulePrefix = "FireBrick Schedule: ";

    public static bool IsScheduleActiveAt(ScheduledRuleDto rule, DateTime localNow)
    {
        if (!rule.Enabled) return false;
        if (rule.Days.Count > 0 && !rule.Days.Contains(localNow.DayOfWeek))
            return false;

        if (!TimeOnly.TryParse(rule.StartTime, out var start) ||
            !TimeOnly.TryParse(rule.EndTime, out var end))
            return false;

        var now = TimeOnly.FromDateTime(localNow);
        if (start <= end)
            return now >= start && now <= end;

        // Overnight window (e.g. 22:00 - 06:00)
        return now >= start || now <= end;
    }

    public void Reconcile(
        List<ScheduledRuleDto> rules,
        WindowsFirewallManager firewall,
        RuleLockMonitor? ruleLock = null,
        DateTime? nowOverride = null)
    {
        var now = nowOverride ?? DateTime.Now;
        var existingRules = firewall.GetRules()
            .Where(r => r.Name.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase))
            .ToDictionary(r => r.Name, StringComparer.OrdinalIgnoreCase);

        bool changed = false;
        var desiredRuleNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var sched in rules)
        {
            bool active = IsScheduleActiveAt(sched, now);
            sched.IsCurrentlyActive = active;
            var fwRuleName = $"{RulePrefix}{sched.Id}";

            if (active)
            {
                desiredRuleNames.Add(fwRuleName);
                if (!existingRules.ContainsKey(fwRuleName))
                {
                    try
                    {
                        firewall.CreateRule(new FirewallRuleDto
                        {
                            Name = fwRuleName,
                            Description = $"FireBrick Scheduled Rule ({sched.Name}): {sched.StartTime}-{sched.EndTime}",
                            Grouping = "FireBrick Scheduled Rules",
                            ApplicationName = sched.ApplicationPath,
                            Direction = sched.Direction,
                            Action = sched.Action,
                            Enabled = true,
                            Profiles = FirewallProfileFlags.All
                        });
                        changed = true;
                    }
                    catch { }
                }
            }
        }

        // Remove any FireBrick Schedule rules that are no longer active
        foreach (var kv in existingRules)
        {
            if (!desiredRuleNames.Contains(kv.Key))
            {
                try
                {
                    firewall.DeleteRule(kv.Key);
                    changed = true;
                }
                catch { }
            }
        }

        if (changed && ruleLock?.IsArmed == true)
        {
            try { ruleLock.Arm(firewall.GetRules()); } catch { }
        }
    }
}
