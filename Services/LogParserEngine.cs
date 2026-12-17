using System.Globalization;
using System.IO;
using System.Text.RegularExpressions;
using LinuxThreatAnalyzer.Models;

namespace LinuxThreatAnalyzer.Services;

public class LogParserEngine
{
    // Apache / Nginx Combined or Common log format
    private static readonly Regex RegexWebAccess = new(
        @"^(?<ip>\S+)\s+\S+\s+(?<user>\S+)\s+\[(?<ts>[^\]]+)\]\s+""(?<req>[^""]*)""\s+(?<status>\d{3})\s+(?<bytes>\d+|-)(?:\s+""(?<ref>[^""]*)""\s+""(?<ua>[^""]*)"")?",
        RegexOptions.Compiled);

    // Apache error.log: [Tue Oct 13 16:28:50 2026] [error] [client 192.168.133.145] ...
    private static readonly Regex RegexApacheError = new(
        @"^\[(?:[A-Za-z]{3}\s+)?(?<mon>[A-Za-z]{3})\s+(?<day>\d{1,2})\s+(?<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(?<year>\d{4})\]\s+\[(?<level>[^\]]+)\]\s+(?:\[pid[^\]]*\]\s+)?(?:\[client\s+(?<ip>[^\]:\s]+)(?::\d+)?\]\s+)?(?<msg>.*)$",
        RegexOptions.Compiled);

    // Standard Syslog: Oct 14 00:37:39 metasploitable rshd[8495]: ...
    private static readonly Regex RegexSyslog = new(
        @"^(?<mon>[A-Za-z]{3})\s+(?<day>\d{1,2})\s+(?<time>\d{2}:\d{2}:\d{2})\s+(?<host>\S+)\s+(?<svc>[^:\s]+)(?:\[\d+\])?:\s*(?<msg>.*)$",
        RegexOptions.Compiled);

    // ISO-8601 Syslog / PostgreSQL / MySQL: 2026-10-13 16:20:05 ... or 2026-10-13T16:20:05...
    private static readonly Regex RegexIsoLog = new(
        @"^(?<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}|\s+[A-Z]{2,5})?\s+(?<msg>.*)$",
        RegexOptions.Compiled);

    // vsftpd.log: Wed Oct 14 00:37:39 2026 [pid 10190] CONNECT: Client "192.168.133.145"
    private static readonly Regex RegexVsftpd = new(
        @"^(?:[A-Za-z]{3}\s+)(?<mon>[A-Za-z]{3})\s+(?<day>\d{1,2})\s+(?<time>\d{2}:\d{2}:\d{2})\s+(?<year>\d{4})\s+\[pid\s+\d+\]\s+(?<msg>.*)$",
        RegexOptions.Compiled);

    // VNC log: 13/10/26 17:01:51 Got connection from client 192.168.133.145
    private static readonly Regex RegexVnc = new(
        @"^(?<d>\d{2})/(?<m>\d{2})/(?<y>\d{2,4})\s+(?<time>\d{2}:\d{2}:\d{2})\s+(?<msg>.*)$",
        RegexOptions.Compiled);

    // UnrealIRCd log: [Tue Oct 13 00:03:39 2026] - Connect - ...
    private static readonly Regex RegexUnreal = new(
        @"^\[(?:[A-Za-z]{3}\s+)(?<mon>[A-Za-z]{3})\s+(?<day>\d{1,2})\s+(?<time>\d{2}:\d{2}:\d{2})\s+(?<year>\d{4})\]\s*-?\s*(?<msg>.*)$",
        RegexOptions.Compiled);

    // Samba log header: [2026/10/13 16:20:05, 1] ...
    private static readonly Regex RegexSambaHeader = new(
        @"^\[(?<y>\d{4})/(?<m>\d{2})/(?<d>\d{2})\s+(?<time>\d{2}:\d{2}:\d{2})[^\]]*\]\s*(?<msg>.*)$",
        RegexOptions.Compiled);

    // last / lastb output: root     pts/1        192.168.133.145  Tue Oct 13 16:25 - 16:25  (00:00)
    private static readonly Regex RegexLast = new(
        @"^(?<user>\S+)\s+(?<tty>\S+)\s+(?<ip>\d{1,3}(?:\.\d{1,3}){3}|[^\s]+)\s+(?:[A-Za-z]{3}\s+)(?<mon>[A-Za-z]{3})\s+(?<day>\d{1,2})\s+(?<hm>\d{2}:\d{2})\s+(?<rest>.*)$",
        RegexOptions.Compiled);

    private static readonly Regex RegexIpv4 = new(
        @"\b(?<ip>(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))\b",
        RegexOptions.Compiled);

    private static readonly Regex RegexUserExtract = new(
        @"(?:for invalid user|for user|for|user=|LOGIN.*by|ruser=|luser=)\s*([A-Za-z0-9_.-]+)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Dictionary<string, int> MonthMap = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Jan"] = 1, ["Feb"] = 2, ["Mar"] = 3, ["Apr"] = 4, ["May"] = 5, ["Jun"] = 6,
        ["Jul"] = 7, ["Aug"] = 8, ["Sep"] = 9, ["Oct"] = 10, ["Nov"] = 11, ["Dec"] = 12
    };

    public List<LogEntry> ParseSnapshot(SystemInspectionSnapshot snapshot)
    {
        var allEntries = new List<LogEntry>();
        var refTime = snapshot.ServerLocalTime ?? snapshot.ServerUtcTime ?? snapshot.CollectedAtLocal;
        int nextId = 1;

        foreach (var file in snapshot.CollectedFiles.Where(f => f.Found && !string.IsNullOrWhiteSpace(f.RawContent)))
        {
            var fileRefTime = file.LastModifiedUtc.HasValue
                ? file.LastModifiedUtc.Value
                : refTime;

            // Prefer server local time year if available
            var anchor = snapshot.ServerLocalTime ?? fileRefTime;
            var entries = ParseSingleFile(file, anchor, ref nextId);
            allEntries.AddRange(entries);
        }

        return allEntries;
    }

    private List<LogEntry> ParseSingleFile(CollectedLogFile file, DateTime anchorTime, ref int nextId)
    {
        var list = new List<LogEntry>();
        var pathLower = file.RemotePath.ToLowerInvariant().Replace('\\', '/');
        var fileName = Path.GetFileName(pathLower);

        // Extract IP from samba filename e.g. /var/log/samba/log.192.168.133.145
        string? sambaIpHint = null;
        if (pathLower.Contains("/samba/"))
        {
            var mIp = RegexIpv4.Match(fileName);
            if (mIp.Success) sambaIpHint = mIp.Groups["ip"].Value;
        }

        DateTime? lastSambaTs = null;
        var lines = file.RawContent.Split('\n');

        foreach (var raw in lines)
        {
            var line = raw.TrimEnd('\r');
            if (string.IsNullOrWhiteSpace(line)) continue;

            LogEntry? entry = null;

            if (pathLower.StartsWith("cmd://last"))
            {
                entry = ParseLastLine(line, file, anchorTime);
            }
            else if (file.Category == LogCategory.WebApacheNginx &&
                     (pathLower.Contains("access") || RegexWebAccess.IsMatch(line)))
            {
                entry = ParseWebAccessLine(line, file);
            }
            else if (file.Category == LogCategory.WebApacheNginx && pathLower.Contains("error"))
            {
                entry = ParseApacheErrorLine(line, file);
            }
            else if (pathLower.Contains("vsftpd"))
            {
                entry = ParseVsftpdLine(line, file);
            }
            else if (pathLower.Contains(".vnc") || pathLower.Contains("vnc"))
            {
                entry = ParseVncLine(line, file);
            }
            else if (pathLower.Contains("ircd") || pathLower.Contains("unreal"))
            {
                entry = ParseUnrealLine(line, file);
            }
            else if (pathLower.Contains("/samba/"))
            {
                entry = ParseSambaLine(line, file, sambaIpHint, ref lastSambaTs);
            }

            if (entry == null)
            {
                entry = ParseGenericOrSyslogLine(line, file, anchorTime, sambaIpHint);
            }

            if (entry != null)
            {
                entry.Id = nextId++;
                list.Add(entry);
            }
        }

        return list;
    }

    private LogEntry? ParseWebAccessLine(string line, CollectedLogFile file)
    {
        var m = RegexWebAccess.Match(line);
        if (!m.Success) return null;

        DateTime? ts = ParseApacheTimestamp(m.Groups["ts"].Value);
        var req = m.Groups["req"].Value;
        var reqParts = req.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var method = reqParts.Length >= 1 ? reqParts[0] : "";
        var url = reqParts.Length >= 2 ? reqParts[1] : req;

        int? status = int.TryParse(m.Groups["status"].Value, out var sc) ? sc : null;
        long.TryParse(m.Groups["bytes"].Value, out var bytes);
        var ua = m.Groups["ua"].Success ? m.Groups["ua"].Value : "";
        var user = m.Groups["user"].Value;
        if (user == "-") user = "";

        return new LogEntry
        {
            Timestamp = ts,
            Category = LogCategory.WebApacheNginx,
            SourceFile = file.RemotePath,
            Service = file.RemotePath.Contains("nginx", StringComparison.OrdinalIgnoreCase) ? "nginx" : "apache2",
            SourceIp = m.Groups["ip"].Value,
            Username = user,
            HttpMethod = method,
            Url = url,
            StatusCode = status,
            ResponseBytes = bytes,
            UserAgent = ua,
            Message = $"{method} {url} -> HTTP {status}",
            RawLine = line
        };
    }

    private LogEntry? ParseApacheErrorLine(string line, CollectedLogFile file)
    {
        var m = RegexApacheError.Match(line);
        if (!m.Success) return null;

        var ts = BuildDate(int.Parse(m.Groups["year"].Value), m.Groups["mon"].Value,
            int.Parse(m.Groups["day"].Value), m.Groups["time"].Value);

        return new LogEntry
        {
            Timestamp = ts,
            Category = LogCategory.WebApacheNginx,
            SourceFile = file.RemotePath,
            Service = "apache2-error",
            SourceIp = m.Groups["ip"].Success ? m.Groups["ip"].Value : ExtractFirstIp(m.Groups["msg"].Value),
            Message = $"[{m.Groups["level"].Value}] {m.Groups["msg"].Value}",
            RawLine = line
        };
    }

    private LogEntry? ParseVsftpdLine(string line, CollectedLogFile file)
    {
        var m = RegexVsftpd.Match(line);
        if (!m.Success) return null;

        var ts = BuildDate(int.Parse(m.Groups["year"].Value), m.Groups["mon"].Value,
            int.Parse(m.Groups["day"].Value), m.Groups["time"].Value);
        var msg = m.Groups["msg"].Value;
        var ip = ExtractFirstIp(msg);
        var userMatch = Regex.Match(msg, @"\[([^\]]+)\]\s+(?:OK|FAIL)\s+LOGIN");

        return new LogEntry
        {
            Timestamp = ts,
            Category = LogCategory.FtpService,
            SourceFile = file.RemotePath,
            Service = "vsftpd",
            SourceIp = ip,
            Username = userMatch.Success ? userMatch.Groups[1].Value : "",
            Message = msg,
            RawLine = line
        };
    }

    private LogEntry? ParseVncLine(string line, CollectedLogFile file)
    {
        var m = RegexVnc.Match(line);
        if (!m.Success) return null;

        int day = int.Parse(m.Groups["d"].Value);
        int month = int.Parse(m.Groups["m"].Value);
        int year = int.Parse(m.Groups["y"].Value);
        if (year < 100) year += 2000;

        DateTime? ts = null;
        if (TimeSpan.TryParse(m.Groups["time"].Value, out var tod))
        {
            try { ts = new DateTime(year, month, day) + tod; } catch { }
        }

        var msg = m.Groups["msg"].Value;
        return new LogEntry
        {
            Timestamp = ts,
            Category = LogCategory.RemoteVncIrc,
            SourceFile = file.RemotePath,
            Service = "Xtightvnc",
            SourceIp = ExtractFirstIp(msg),
            Message = msg,
            RawLine = line
        };
    }

    private LogEntry? ParseUnrealLine(string line, CollectedLogFile file)
    {
        var m = RegexUnreal.Match(line);
        if (!m.Success) return null;

        var ts = BuildDate(int.Parse(m.Groups["year"].Value), m.Groups["mon"].Value,
            int.Parse(m.Groups["day"].Value), m.Groups["time"].Value);
        var msg = m.Groups["msg"].Value;

        return new LogEntry
        {
            Timestamp = ts,
            Category = LogCategory.RemoteVncIrc,
            SourceFile = file.RemotePath,
            Service = "unrealircd",
            SourceIp = ExtractFirstIp(msg),
            Message = msg,
            RawLine = line
        };
    }

    private LogEntry? ParseSambaLine(string line, CollectedLogFile file, string? ipHint, ref DateTime? lastTs)
    {
        var m = RegexSambaHeader.Match(line);
        if (m.Success)
        {
            int y = int.Parse(m.Groups["y"].Value);
            int mo = int.Parse(m.Groups["m"].Value);
            int d = int.Parse(m.Groups["d"].Value);
            if (TimeSpan.TryParse(m.Groups["time"].Value, out var tod))
            {
                try { lastTs = new DateTime(y, mo, d) + tod; } catch { }
            }

            var msg = m.Groups["msg"].Value;
            return new LogEntry
            {
                Timestamp = lastTs,
                Category = LogCategory.SambaDatabase,
                SourceFile = file.RemotePath,
                Service = "smbd",
                SourceIp = ExtractFirstIp(msg) is { Length: > 0 } ip ? ip : (ipHint ?? ""),
                Message = msg,
                RawLine = line
            };
        }

        // Indented continuation line in Samba log
        if (lastTs.HasValue && line.StartsWith("  "))
        {
            var trimmed = line.Trim();
            if (string.IsNullOrEmpty(trimmed)) return null;
            return new LogEntry
            {
                Timestamp = lastTs,
                Category = LogCategory.SambaDatabase,
                SourceFile = file.RemotePath,
                Service = "smbd",
                SourceIp = ExtractFirstIp(trimmed) is { Length: > 0 } ip ? ip : (ipHint ?? ""),
                Message = trimmed,
                RawLine = line
            };
        }

        return null;
    }

    private LogEntry? ParseLastLine(string line, CollectedLogFile file, DateTime anchor)
    {
        if (line.StartsWith("wtmp ") || line.StartsWith("btmp ") || line.StartsWith("reboot "))
            return null;

        var m = RegexLast.Match(line);
        if (!m.Success) return null;

        var ts = InferYearDate(m.Groups["mon"].Value, int.Parse(m.Groups["day"].Value), m.Groups["hm"].Value + ":00", anchor);
        var isFail = file.RemotePath.Contains("lastb", StringComparison.OrdinalIgnoreCase);

        return new LogEntry
        {
            Timestamp = ts,
            Category = LogCategory.AuthSecurity,
            SourceFile = file.RemotePath,
            Service = isFail ? "lastb(로그인실패)" : "last(로그인성공)",
            SourceIp = ExtractFirstIp(m.Groups["ip"].Value),
            Username = m.Groups["user"].Value,
            Message = $"{(isFail ? "로그인 실패" : "로그인 성공")} user={m.Groups["user"].Value} tty={m.Groups["tty"].Value} from={m.Groups["ip"].Value} ({m.Groups["rest"].Value.Trim()})",
            RawLine = line
        };
    }

    private LogEntry? ParseGenericOrSyslogLine(string line, CollectedLogFile file, DateTime anchor, string? ipHint)
    {
        // Try standard syslog
        var ms = RegexSyslog.Match(line);
        if (ms.Success)
        {
            var ts = InferYearDate(ms.Groups["mon"].Value, int.Parse(ms.Groups["day"].Value), ms.Groups["time"].Value, anchor);
            var msg = ms.Groups["msg"].Value;
            var svc = ms.Groups["svc"].Value;
            var ip = ExtractFirstIp(msg);
            if (string.IsNullOrEmpty(ip) && !string.IsNullOrEmpty(ipHint)) ip = ipHint;
            var userMatch = RegexUserExtract.Match(msg);

            return new LogEntry
            {
                Timestamp = ts,
                Category = file.Category,
                SourceFile = file.RemotePath,
                Service = svc,
                SourceIp = ip,
                Username = userMatch.Success ? userMatch.Groups[1].Value : "",
                Message = msg,
                RawLine = line
            };
        }

        // Try ISO timestamp (PostgreSQL, modern syslog, audit/mysql)
        var mi = RegexIsoLog.Match(line);
        if (mi.Success)
        {
            DateTime? ts = DateTime.TryParse(mi.Groups["ts"].Value, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed)
                ? parsed : null;
            var msg = mi.Groups["msg"].Value;
            var svc = file.RemotePath.Contains("postgres", StringComparison.OrdinalIgnoreCase) ? "postgresql"
                : file.RemotePath.Contains("mysql", StringComparison.OrdinalIgnoreCase) ? "mysql"
                : Path.GetFileNameWithoutExtension(file.RemotePath);

            return new LogEntry
            {
                Timestamp = ts,
                Category = file.Category,
                SourceFile = file.RemotePath,
                Service = svc,
                SourceIp = ExtractFirstIp(msg) is { Length: > 0 } isoIp ? isoIp : (ipHint ?? ""),
                Message = msg,
                RawLine = line
            };
        }

        // Fallback for unrecognized non-empty lines (e.g. Tomcat stacktrace/info)
        return new LogEntry
        {
            Timestamp = null,
            Category = file.Category,
            SourceFile = file.RemotePath,
            Service = Path.GetFileName(file.RemotePath),
            SourceIp = ExtractFirstIp(line) is { Length: > 0 } fallbackIp ? fallbackIp : (ipHint ?? ""),
            Message = line.Length > 300 ? line[..300] : line,
            RawLine = line
        };
    }

    private static DateTime? ParseApacheTimestamp(string raw)
    {
        // Format: 13/Oct/2026:16:28:50 -0400
        var spaceIdx = raw.IndexOf(' ');
        var dtPart = spaceIdx > 0 ? raw[..spaceIdx] : raw;
        if (DateTime.TryParseExact(dtPart, "dd/MMM/yyyy:HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt))
            return dt;
        return null;
    }

    private static DateTime? BuildDate(int year, string monStr, int day, string timeStr)
    {
        if (!MonthMap.TryGetValue(monStr, out var mon)) return null;
        if (!TimeSpan.TryParse(timeStr, out var tod)) return null;
        try { return new DateTime(year, mon, day) + tod; } catch { return null; }
    }

    private static DateTime? InferYearDate(string monStr, int day, string timeStr, DateTime anchor)
    {
        if (!MonthMap.TryGetValue(monStr, out var mon)) return null;
        if (!TimeSpan.TryParse(timeStr, out var tod)) return null;

        int year = anchor.Year;
        DateTime candidate;
        try
        {
            candidate = new DateTime(year, mon, day) + tod;
        }
        catch
        {
            // Leap year Feb 29 edge case
            try { candidate = new DateTime(year - 1, mon, day) + tod; } catch { return null; }
        }

        // If the parsed syslog date is more than 3 days in the future relative to server anchor, assume previous year
        if (candidate > anchor.AddDays(3))
        {
            try { candidate = new DateTime(year - 1, mon, day) + tod; } catch { }
        }

        return candidate;
    }

    public static string ExtractFirstIp(string text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        foreach (Match m in RegexIpv4.Matches(text))
        {
            var ip = m.Groups["ip"].Value;
            if (ip != "0.0.0.0" && ip != "255.255.255.255")
                return ip;
        }
        return "";
    }
}
