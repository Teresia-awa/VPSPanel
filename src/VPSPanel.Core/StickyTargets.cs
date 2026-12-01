using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace VPSPanel.Core;

[JsonConverter(typeof(JsonStringEnumConverter<SchedulingMode>))]
public enum SchedulingMode { LatencyFirst, Balanced }

internal static class StickyTargets
{
    private static readonly Lazy<HashSet<string>> Suffixes = new(ReadSuffixes);

    private static HashSet<string> ReadSuffixes()
    {
        using var reader = new StreamReader(typeof(StickyTargets).Assembly.GetManifestResourceStream("VPSPanel.public-suffixes")!);
        var rules = new HashSet<string>(StringComparer.Ordinal);
        var idn = new IdnMapping();
        while (reader.ReadLine() is { } line)
        {
            if (line.Length == 0 || line.StartsWith("//", StringComparison.Ordinal)) continue;
            var text = line.Trim();
            string prefix = text.StartsWith("*.") ? "*." : text.StartsWith('!') ? "!" : "";
            rules.Add(prefix + idn.GetAscii(text[prefix.Length..]).ToLowerInvariant());
        }
        return rules;
    }

    internal static string Site(string target)
    {
        if (IPAddress.TryParse(target, out var ip)) return ip.ToString();
        var domain = RuleEngine.Domain(target);
        var labels = domain.Split('.');
        var suffixes = Suffixes.Value;
        for (int i = 0; i < labels.Length; i++)
        {
            string suffix = string.Join('.', labels, i, labels.Length - i);
            if (suffixes.Contains("!" + suffix)) return suffix;
            int match = suffixes.Contains(suffix) ? i : -1;
            if (i > 0 && suffixes.Contains("*." + suffix)) match = i - 1;
            if (match >= 0) return string.Join('.', labels, Math.Max(0, match - 1), labels.Length - Math.Max(0, match - 1));
        }
        return domain; // An unknown suffix or a local name is scoped to the exact host.
    }

    internal static string Key(string target) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Site(target))).AsSpan(0,16));
}
