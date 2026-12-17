using System.Diagnostics;
using LinuxThreatAnalyzer.Models;

namespace LinuxThreatAnalyzer.Services;

public class AnalysisService
{
    private readonly ThreatDetectionEngine _detector = new();

    public AnalysisResult Analyze(
        List<LogEntry> allParsedLogs,
        SystemInspectionSnapshot? snapshot,
        FilterCriteria filter)
    {
        var sw = Stopwatch.StartNew();

        // 1. Determine Reference Anchor Time (ServerTime / LatestLogTime / LocalTime)
        var latestLogTime = allParsedLogs
            .Where(l => l.Timestamp.HasValue)
            .Select(l => l.Timestamp!.Value)
            .DefaultIfEmpty()
            .Max();

        DateTime anchor = filter.ReferenceMode switch
        {
            TimeReferenceMode.ServerTime => snapshot?.ServerLocalTime ?? (latestLogTime != default ? latestLogTime : DateTime.Now),
            TimeReferenceMode.LatestLogTime => latestLogTime != default ? latestLogTime : (snapshot?.ServerLocalTime ?? DateTime.Now),
            _ => DateTime.Now
        };

        // 2. Compute Filter Date Window
        DateTime? startWindow = null;
        DateTime? endWindow = null;

        switch (filter.RangePreset)
        {
            case TimeRangePreset.Last1Day:
                startWindow = anchor.AddDays(-1);
                endWindow = anchor.AddMinutes(5);
                break;
            case TimeRangePreset.Last3Days:
                startWindow = anchor.AddDays(-3);
                endWindow = anchor.AddMinutes(5);
                break;
            case TimeRangePreset.Last5Days:
                startWindow = anchor.AddDays(-5);
                endWindow = anchor.AddMinutes(5);
                break;
            case TimeRangePreset.Last7Days:
                startWindow = anchor.AddDays(-7);
                endWindow = anchor.AddMinutes(5);
                break;
            case TimeRangePreset.Last10Days:
                startWindow = anchor.AddDays(-10);
                endWindow = anchor.AddMinutes(5);
                break;
            case TimeRangePreset.Last30Days:
                startWindow = anchor.AddDays(-30);
                endWindow = anchor.AddMinutes(5);
                break;
            case TimeRangePreset.ExactDaysAgo:
                var targetDay = anchor.Date.AddDays(-Math.Max(0, filter.ExactDaysAgo));
                startWindow = targetDay;
                endWindow = targetDay.AddDays(1).AddSeconds(-1);
                break;
            case TimeRangePreset.CustomRange:
                startWindow = filter.CustomStartDate?.Date;
                endWindow = filter.CustomEndDate?.Date.AddDays(1).AddSeconds(-1);
                break;
            case TimeRangePreset.All:
            default:
                break;
        }

        // 3. Filter logs by Date Window, Selected Days-of-Week, Category, Analyst IP exclusion, Keyword
        var allDaysSelected = filter.SelectedDaysOfWeek.Count == 7 || filter.SelectedDaysOfWeek.Count == 0;
        var filtered = new List<LogEntry>(allParsedLogs.Count);

        foreach (var entry in allParsedLogs)
        {
            if (filter.CategoryFilter != LogCategory.All && entry.Category != filter.CategoryFilter)
                continue;

            if (filter.ExcludeAnalystIp && !string.IsNullOrWhiteSpace(filter.AnalystIp) &&
                string.Equals(entry.SourceIp, filter.AnalystIp.Trim(), StringComparison.OrdinalIgnoreCase))
                continue;

            if (startWindow.HasValue || endWindow.HasValue || !allDaysSelected)
            {
                if (!entry.Timestamp.HasValue)
                    continue;

                var ts = entry.Timestamp.Value;
                if (startWindow.HasValue && ts < startWindow.Value) continue;
                if (endWindow.HasValue && ts > endWindow.Value) continue;
                if (!allDaysSelected && !filter.SelectedDaysOfWeek.Contains(ts.DayOfWeek)) continue;
            }

            if (!string.IsNullOrWhiteSpace(filter.SearchKeyword))
            {
                var kw = filter.SearchKeyword.Trim();
                if (!entry.RawLine.Contains(kw, StringComparison.OrdinalIgnoreCase) &&
                    !entry.SourceIp.Contains(kw, StringComparison.OrdinalIgnoreCase) &&
                    !entry.Url.Contains(kw, StringComparison.OrdinalIgnoreCase) &&
                    !entry.Service.Contains(kw, StringComparison.OrdinalIgnoreCase))
                    continue;
            }

            filtered.Add(entry);
        }

        // 4. Run Threat Detection Engine on Filtered Logs (+ Volatile threats if All or Volatile category)
        bool includeVolatile = filter.CategoryFilter is LogCategory.All or LogCategory.VolatileSystem;
        var (threatGroups, customRuleCount) = _detector.DetectThreats(filtered, snapshot, includeVolatile);

        // Apply optional min severity filter to ThreatGroups
        if (filter.MinSeverity.HasValue)
        {
            threatGroups = threatGroups.Where(g => g.Severity >= filter.MinSeverity.Value).ToList();
            for (int i = 0; i < threatGroups.Count; i++) threatGroups[i].Rank = i + 1;
        }

        // 5. Build Statistics
        var webLogs = filtered.Where(l => l.IsWebLog).ToList();
        var ipAnalyses = BuildIpAnalyses(filtered, threatGroups);
        var urlAnalyses = BuildUrlAnalyses(webLogs);
        var statusCodes = BuildStatusCodes(webLogs);
        var sourceStats = BuildSourceStats(allParsedLogs, filtered, snapshot);

        var timedFiltered = filtered.Where(l => l.Timestamp.HasValue).Select(l => l.Timestamp!.Value).ToList();

        sw.Stop();

        return new AnalysisResult
        {
            ReferenceAnchorTime = anchor,
            FilterStartTime = startWindow,
            FilterEndTime = endWindow,
            TotalRawLogs = allParsedLogs.Count,
            FilteredLogsCount = filtered.Count,
            WebLogsCount = webLogs.Count,
            TotalWebBytes = webLogs.Sum(w => w.ResponseBytes),
            UniqueIpCount = ipAnalyses.Count,
            UniqueUrlCount = urlAnalyses.Count,
            Web4xxCount = webLogs.Count(w => w.StatusCode is >= 400 and < 500),
            Web5xxCount = webLogs.Count(w => w.StatusCode is >= 500 and < 600),
            AuthFailureCount = filtered.Count(l => l.Category == LogCategory.AuthSecurity &&
                (l.RawLine.Contains("Failed", StringComparison.OrdinalIgnoreCase) ||
                 l.RawLine.Contains("Invalid user", StringComparison.OrdinalIgnoreCase) ||
                 l.RawLine.Contains("failure", StringComparison.OrdinalIgnoreCase))),
            ThreatRelatedLogsCount = filtered.Count(l => l.IsThreatRelated),
            CriticalGroupCount = threatGroups.Count(g => g.Severity == ThreatSeverity.Critical),
            HighGroupCount = threatGroups.Count(g => g.Severity == ThreatSeverity.High),
            MediumGroupCount = threatGroups.Count(g => g.Severity == ThreatSeverity.Medium),
            LowGroupCount = threatGroups.Count(g => g.Severity == ThreatSeverity.Low),
            EarliestLogTime = timedFiltered.Count > 0 ? timedFiltered.Min() : null,
            LatestLogTime = timedFiltered.Count > 0 ? timedFiltered.Max() : null,
            CustomRulesLoadedCount = customRuleCount,
            AnalysisElapsedSeconds = sw.Elapsed.TotalSeconds,
            FilteredLogs = filtered,
            ThreatGroups = threatGroups,
            IpAnalyses = ipAnalyses,
            UrlAnalyses = urlAnalyses,
            StatusCodes = statusCodes,
            SourceStats = sourceStats
        };
    }

    private static List<IpAnalysisItem> BuildIpAnalyses(List<LogEntry> logs, List<ThreatGroup> groups)
    {
        var ipLogs = logs.Where(l => !string.IsNullOrWhiteSpace(l.SourceIp) && l.SourceIp != "127.0.0.1" && l.SourceIp != "::1").ToList();
        var total = Math.Max(ipLogs.Count, 1);

        var groupsByIp = groups
            .Where(g => !string.IsNullOrWhiteSpace(g.AttackerIp))
            .GroupBy(g => g.AttackerIp)
            .ToDictionary(g => g.Key, g => g.ToList());

        return ipLogs
            .GroupBy(l => l.SourceIp)
            .Select(g =>
            {
                var list = g.ToList();
                var web = list.Where(x => x.IsWebLog).ToList();
                var timed = list.Where(x => x.Timestamp.HasValue).Select(x => x.Timestamp!.Value).ToList();
                groupsByIp.TryGetValue(g.Key, out var ipThreats);

                var topUa = web.Where(x => !string.IsNullOrEmpty(x.UserAgent))
                    .GroupBy(x => x.UserAgent)
                    .OrderByDescending(u => u.Count())
                    .Select(u => u.Key)
                    .FirstOrDefault() ?? "-";

                var services = list.Select(x => x.Service).Where(s => !string.IsNullOrEmpty(s)).Distinct().Take(5);
                var maxSev = list.Max(x => x.Severity);
                if (ipThreats != null && ipThreats.Count > 0)
                {
                    var groupMax = ipThreats.Max(t => t.Severity);
                    if (groupMax > maxSev) maxSev = groupMax;
                }

                var attackTypes = ipThreats != null
                    ? string.Join(", ", ipThreats.Select(t => t.Category).Distinct().Take(4))
                    : string.Join(", ", list.SelectMany(x => x.ThreatTags).Distinct().Take(4));

                return new IpAnalysisItem
                {
                    IpAddress = g.Key,
                    TotalEvents = list.Count,
                    WebRequests = web.Count,
                    ErrorResponses = web.Count(x => x.StatusCode is >= 400),
                    AuthOrServiceEvents = list.Count - web.Count,
                    ThreatHits = list.Count(x => x.IsThreatRelated),
                    ThreatGroupCount = ipThreats?.Count ?? 0,
                    MaxSeverity = maxSev,
                    ServicesSummary = string.Join(", ", services),
                    TopUserAgent = topUa.Length > 70 ? topUa[..70] + "..." : topUa,
                    TopAttackTypes = string.IsNullOrEmpty(attackTypes) ? "정상/특이사항 없음" : attackTypes,
                    FirstSeen = timed.Count > 0 ? timed.Min() : null,
                    LastSeen = timed.Count > 0 ? timed.Max() : null,
                    SharePercent = list.Count * 100.0 / total
                };
            })
            .OrderByDescending(x => x.MaxSeverity)
            .ThenByDescending(x => x.ThreatHits)
            .ThenByDescending(x => x.TotalEvents)
            .ToList();
    }

    private static List<UrlAnalysisItem> BuildUrlAnalyses(List<LogEntry> webLogs)
    {
        return webLogs
            .Where(w => !string.IsNullOrWhiteSpace(w.Url))
            .GroupBy(w => w.Url)
            .Select(g =>
            {
                var list = g.ToList();
                var statuses = list.Where(x => x.StatusCode.HasValue)
                    .GroupBy(x => x.StatusCode!.Value)
                    .OrderByDescending(s => s.Count())
                    .Take(4)
                    .Select(s => $"{s.Key}({s.Count()})");

                var tags = list.SelectMany(x => x.ThreatTags).Distinct().Take(3).ToList();

                return new UrlAnalysisItem
                {
                    Url = g.Key,
                    RequestCount = list.Count,
                    UniqueIpCount = list.Select(x => x.SourceIp).Distinct().Count(),
                    Methods = string.Join(", ", list.Select(x => x.HttpMethod).Distinct()),
                    StatusCodesSummary = string.Join(", ", statuses),
                    ErrorCount = list.Count(x => x.StatusCode is >= 400),
                    ThreatHits = list.Count(x => x.IsThreatRelated),
                    MaxSeverity = list.Max(x => x.Severity),
                    ThreatTagsSummary = tags.Count > 0 ? string.Join(", ", tags) : "-",
                    TotalBytes = list.Sum(x => x.ResponseBytes)
                };
            })
            .OrderByDescending(u => u.MaxSeverity)
            .ThenByDescending(u => u.RequestCount)
            .ToList();
    }

    private static List<StatusCodeItem> BuildStatusCodes(List<LogEntry> webLogs)
    {
        var total = Math.Max(webLogs.Count, 1);
        return webLogs
            .Where(w => w.StatusCode.HasValue)
            .GroupBy(w => w.StatusCode!.Value)
            .Select(g =>
            {
                var list = g.ToList();
                var code = g.Key;
                return new StatusCodeItem
                {
                    StatusCode = code,
                    Description = GetHttpStatusDescription(code),
                    ClassGroup = $"{code / 100}xx",
                    Count = list.Count,
                    Percentage = list.Count * 100.0 / total,
                    UniqueIpCount = list.Select(x => x.SourceIp).Distinct().Count(),
                    SampleUrl = list.GroupBy(x => x.Url).OrderByDescending(u => u.Count()).Select(u => u.Key).FirstOrDefault() ?? "-"
                };
            })
            .OrderByDescending(s => s.Count)
            .ToList();
    }

    private static List<LogSourceStatItem> BuildSourceStats(
        List<LogEntry> allLogs,
        List<LogEntry> filteredLogs,
        SystemInspectionSnapshot? snapshot)
    {
        var allByFile = allLogs.GroupBy(l => l.SourceFile).ToDictionary(g => g.Key, g => g.Count());
        var filtByFile = filteredLogs.GroupBy(l => l.SourceFile).ToDictionary(g => g.Key, g => g.ToList());

        if (snapshot != null && snapshot.CollectedFiles.Count > 0)
        {
            return snapshot.CollectedFiles
                .Select(f =>
                {
                    allByFile.TryGetValue(f.RemotePath, out var totalCnt);
                    filtByFile.TryGetValue(f.RemotePath, out var filtList);
                    return new LogSourceStatItem
                    {
                        SourceName = System.IO.Path.GetFileName(f.RemotePath.Replace("cmd://", "")),
                        RemotePath = f.RemotePath,
                        Category = f.Category,
                        TotalLines = totalCnt > 0 ? totalCnt : f.LineCount,
                        FilteredLines = filtList?.Count ?? 0,
                        ThreatLines = filtList?.Count(x => x.IsThreatRelated) ?? 0,
                        Found = f.Found,
                        SizeFormatted = f.SizeFormatted
                    };
                })
                .OrderByDescending(s => s.Found)
                .ThenByDescending(s => s.ThreatLines)
                .ThenByDescending(s => s.FilteredLines)
                .ToList();
        }

        return allByFile.Select(kv =>
        {
            filtByFile.TryGetValue(kv.Key, out var filtList);
            return new LogSourceStatItem
            {
                SourceName = System.IO.Path.GetFileName(kv.Key),
                RemotePath = kv.Key,
                Category = LogPathCatalog.InferCategoryFromPath(kv.Key),
                TotalLines = kv.Value,
                FilteredLines = filtList?.Count ?? 0,
                ThreatLines = filtList?.Count(x => x.IsThreatRelated) ?? 0,
                Found = true,
                SizeFormatted = "-"
            };
        }).ToList();
    }

    private static string GetHttpStatusDescription(int code) => code switch
    {
        200 => "OK (정상 응답)",
        201 => "Created (생성됨)",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently (영구 이동)",
        302 => "Found (임시 리다이렉트)",
        304 => "Not Modified",
        400 => "Bad Request (잘못된 요청/공격 페이로드 의심)",
        401 => "Unauthorized (인증 필요)",
        403 => "Forbidden (접근 거부)",
        404 => "Not Found (경로 없음/디렉터리 스캔 지표)",
        405 => "Method Not Allowed (비허용 메서드)",
        408 => "Request Timeout",
        414 => "URI Too Long (과도한 페이로드)",
        500 => "Internal Server Error (서버 오류/익스플로잇 반응 의심)",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => $"HTTP {code}"
    };
}
