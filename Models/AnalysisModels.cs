namespace LinuxThreatAnalyzer.Models;

public class LogEntry
{
    public int Id { get; set; }
    public DateTime? Timestamp { get; set; }
    public LogCategory Category { get; set; }
    public string SourceFile { get; set; } = "";
    public string Service { get; set; } = "";
    public string SourceIp { get; set; } = "";
    public string Username { get; set; } = "";
    public string HttpMethod { get; set; } = "";
    public string Url { get; set; } = "";
    public int? StatusCode { get; set; }
    public long ResponseBytes { get; set; }
    public string UserAgent { get; set; } = "";
    public string Message { get; set; } = "";
    public string RawLine { get; set; } = "";
    public ThreatSeverity Severity { get; set; } = ThreatSeverity.Info;
    public List<string> ThreatTags { get; set; } = new();

    public bool IsWebLog => Category == LogCategory.WebApacheNginx && !string.IsNullOrEmpty(HttpMethod);
    public bool IsThreatRelated => ThreatTags.Count > 0 || Severity >= ThreatSeverity.Medium;
    public string TimestampText => Timestamp.HasValue ? Timestamp.Value.ToString("yyyy-MM-dd HH:mm:ss") : "-";
    public string DayOfWeekText => Timestamp.HasValue ? Timestamp.Value.DayOfWeek.ToKoreanShort() : "-";
    public string CategoryDisplay => Category.ToKoreanLabel();
    public string SeverityDisplay => Severity.ToKoreanLabel();
    public string StatusCodeText => StatusCode.HasValue ? StatusCode.Value.ToString() : "-";
    public string ThreatTagsText => ThreatTags.Count > 0 ? string.Join(", ", ThreatTags) : "";
    public string ShortSourceFile => string.IsNullOrEmpty(SourceFile) ? "-" : System.IO.Path.GetFileName(SourceFile);
}

public class ThreatGroup
{
    public int Rank { get; set; }
    public string RuleId { get; set; } = "";
    public ThreatSeverity Severity { get; set; }
    public string Category { get; set; } = "";
    public string Title { get; set; } = "";
    public string AttackerIp { get; set; } = "";
    public string TargetPathOrService { get; set; } = "";
    public string LogSourcesSummary { get; set; } = "";
    public string MitreAttack { get; set; } = "";
    public string StatusOrStateSummary { get; set; } = "";
    public int Count { get; set; }
    public DateTime? FirstSeen { get; set; }
    public DateTime? LastSeen { get; set; }
    public string Interpretation { get; set; } = "";
    public string Recommendation { get; set; } = "";
    public List<LogEntry> MatchedLogs { get; set; } = new();
    public List<string> EvidenceLines { get; set; } = new();

    public string SeverityDisplay => Severity.ToKoreanLabel();
    public string TimeRangeText
    {
        get
        {
            if (!FirstSeen.HasValue && !LastSeen.HasValue) return "실시간 스냅샷 점검";
            if (FirstSeen.HasValue && LastSeen.HasValue)
            {
                if (FirstSeen.Value == LastSeen.Value)
                    return FirstSeen.Value.ToString("yyyy-MM-dd HH:mm:ss");
                return $"{FirstSeen.Value:yyyy-MM-dd HH:mm:ss} ~ {LastSeen.Value:yyyy-MM-dd HH:mm:ss}";
            }
            return (FirstSeen ?? LastSeen)!.Value.ToString("yyyy-MM-dd HH:mm:ss");
        }
    }

    public string CountText => $"{Count:N0}건";
    public string EvidencePreview => EvidenceLines.Count > 0
        ? string.Join(Environment.NewLine, EvidenceLines.Take(12))
        : string.Join(Environment.NewLine, MatchedLogs.Take(12).Select(l => l.RawLine));
}

public class IpAnalysisItem
{
    public string IpAddress { get; set; } = "";
    public int TotalEvents { get; set; }
    public int WebRequests { get; set; }
    public int ErrorResponses { get; set; }
    public int AuthOrServiceEvents { get; set; }
    public int ThreatHits { get; set; }
    public int ThreatGroupCount { get; set; }
    public ThreatSeverity MaxSeverity { get; set; } = ThreatSeverity.Info;
    public string ServicesSummary { get; set; } = "";
    public string TopUserAgent { get; set; } = "";
    public string TopAttackTypes { get; set; } = "";
    public DateTime? FirstSeen { get; set; }
    public DateTime? LastSeen { get; set; }
    public double SharePercent { get; set; }

    public string MaxSeverityDisplay => MaxSeverity.ToKoreanLabel();
    public string TimeRangeText => FirstSeen.HasValue && LastSeen.HasValue
        ? $"{FirstSeen:MM-dd HH:mm} ~ {LastSeen:MM-dd HH:mm}"
        : "-";
    public string ErrorRateText => WebRequests > 0 ? $"{ErrorResponses * 100.0 / WebRequests:F1}%" : "-";
}

public class UrlAnalysisItem
{
    public string Url { get; set; } = "";
    public int RequestCount { get; set; }
    public int UniqueIpCount { get; set; }
    public string Methods { get; set; } = "";
    public string StatusCodesSummary { get; set; } = "";
    public int ErrorCount { get; set; }
    public int ThreatHits { get; set; }
    public ThreatSeverity MaxSeverity { get; set; } = ThreatSeverity.Info;
    public string ThreatTagsSummary { get; set; } = "";
    public long TotalBytes { get; set; }

    public string MaxSeverityDisplay => MaxSeverity.ToKoreanLabel();
    public string TotalBytesText => TotalBytes >= 1024 * 1024
        ? $"{TotalBytes / (1024.0 * 1024.0):F1} MB"
        : TotalBytes >= 1024 ? $"{TotalBytes / 1024.0:F1} KB" : $"{TotalBytes} B";
}

public class StatusCodeItem
{
    public int StatusCode { get; set; }
    public string Description { get; set; } = "";
    public string ClassGroup { get; set; } = "";
    public int Count { get; set; }
    public double Percentage { get; set; }
    public int UniqueIpCount { get; set; }
    public string SampleUrl { get; set; } = "";

    public string PercentageText => $"{Percentage:F1}%";
}

public class LogSourceStatItem
{
    public string SourceName { get; set; } = "";
    public string RemotePath { get; set; } = "";
    public LogCategory Category { get; set; }
    public int TotalLines { get; set; }
    public int FilteredLines { get; set; }
    public int ThreatLines { get; set; }
    public bool Found { get; set; }
    public string SizeFormatted { get; set; } = "";

    public string CategoryDisplay => Category.ToKoreanLabel();
    public string StatusDisplay => Found ? "수집 완료" : "경로 없음";
}

public class ProcessInfoItem
{
    public string User { get; set; } = "";
    public int Pid { get; set; }
    public string Cpu { get; set; } = "";
    public string Mem { get; set; } = "";
    public string Stat { get; set; } = "";
    public string StartTime { get; set; } = "";
    public string Command { get; set; } = "";
    public bool IsSuspicious { get; set; }
    public string SuspiciousReason { get; set; } = "";
}

public class SocketInfoItem
{
    public string Protocol { get; set; } = "";
    public string LocalAddress { get; set; } = "";
    public string ForeignAddress { get; set; } = "";
    public string State { get; set; } = "";
    public string PidProgram { get; set; } = "";
    public bool IsSuspicious { get; set; }
    public string SuspiciousReason { get; set; } = "";
}

public class PersistenceCheckItem
{
    public string CheckName { get; set; } = "";
    public string TargetPath { get; set; } = "";
    public ThreatSeverity Severity { get; set; }
    public string Status { get; set; } = "";
    public string Detail { get; set; } = "";

    public string SeverityDisplay => Severity.ToKoreanLabel();
}

public class SystemInspectionSnapshot
{
    public string TargetHost { get; set; } = "";
    public string Hostname { get; set; } = "";
    public string OsInfo { get; set; } = "";
    public string KernelInfo { get; set; } = "";
    public string Uptime { get; set; } = "";
    public string IpAddresses { get; set; } = "";
    public DateTime? ServerLocalTime { get; set; }
    public DateTime? ServerUtcTime { get; set; }
    public DateTime CollectedAtLocal { get; set; } = DateTime.Now;
    public DateTime CollectedAtUtc { get; set; } = DateTime.UtcNow;
    public TimeSpan? ClockSkew { get; set; }
    public string RawSystemBaseline { get; set; } = "";
    public string RawProcessOutput { get; set; } = "";
    public string RawSocketOutput { get; set; } = "";
    public string RawLastOutput { get; set; } = "";
    public string RawLastbOutput { get; set; } = "";
    public string RawPersistenceOutput { get; set; } = "";
    public string RawRecentFilesOutput { get; set; } = "";
    public List<ProcessInfoItem> Processes { get; set; } = new();
    public List<SocketInfoItem> Sockets { get; set; } = new();
    public List<PersistenceCheckItem> PersistenceChecks { get; set; } = new();
    public List<CollectedLogFile> CollectedFiles { get; set; } = new();

    public bool HasSignificantClockSkew => ClockSkew.HasValue && Math.Abs(ClockSkew.Value.TotalHours) >= 1.0;
    public string ClockSkewDescription
    {
        get
        {
            if (!ClockSkew.HasValue) return "확인 불가";
            var ts = ClockSkew.Value;
            if (Math.Abs(ts.TotalMinutes) < 5) return "정상 (오차 5분 이내)";
            var sign = ts.TotalSeconds < 0 ? "-" : "+";
            var abs = ts.Duration();
            return $"{sign}{(int)abs.TotalDays}일 {abs.Hours}시간 {abs.Minutes}분 (서버 시각이 로컬 대비 {(ts.TotalSeconds < 0 ? "느림" : "빠름")})";
        }
    }
}

public class FilterCriteria
{
    public TimeReferenceMode ReferenceMode { get; set; } = TimeReferenceMode.ServerTime;
    public TimeRangePreset RangePreset { get; set; } = TimeRangePreset.All;
    public int ExactDaysAgo { get; set; } = 5;
    public DateTime? CustomStartDate { get; set; }
    public DateTime? CustomEndDate { get; set; }
    public HashSet<DayOfWeek> SelectedDaysOfWeek { get; set; } = new()
    {
        DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday,
        DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday
    };
    public LogCategory CategoryFilter { get; set; } = LogCategory.All;
    public ThreatSeverity? MinSeverity { get; set; }
    public string SearchKeyword { get; set; } = "";
    public bool ExcludeAnalystIp { get; set; } = false;
    public string AnalystIp { get; set; } = "";
}

public class CustomThreatRule
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Category { get; set; } = "사용자 정의 규칙";
    public string Severity { get; set; } = "High";
    public string Pattern { get; set; } = "";
    public string TargetField { get; set; } = "Any"; // Any, RawLine, Url, UserAgent, Message
    public string MitreAttack { get; set; } = "T1190 Exploit Public-Facing Application";
    public string Interpretation { get; set; } = "";
    public string Recommendation { get; set; } = "";
    public bool Enabled { get; set; } = true;
}

public class AnalysisResult
{
    public DateTime ReferenceAnchorTime { get; set; }
    public DateTime? FilterStartTime { get; set; }
    public DateTime? FilterEndTime { get; set; }
    public int TotalRawLogs { get; set; }
    public int FilteredLogsCount { get; set; }
    public int WebLogsCount { get; set; }
    public long TotalWebBytes { get; set; }
    public int UniqueIpCount { get; set; }
    public int UniqueUrlCount { get; set; }
    public int Web4xxCount { get; set; }
    public int Web5xxCount { get; set; }
    public int AuthFailureCount { get; set; }
    public int ThreatRelatedLogsCount { get; set; }
    public int CriticalGroupCount { get; set; }
    public int HighGroupCount { get; set; }
    public int MediumGroupCount { get; set; }
    public int LowGroupCount { get; set; }
    public DateTime? EarliestLogTime { get; set; }
    public DateTime? LatestLogTime { get; set; }
    public int CustomRulesLoadedCount { get; set; }
    public double AnalysisElapsedSeconds { get; set; }

    public List<LogEntry> FilteredLogs { get; set; } = new();
    public List<ThreatGroup> ThreatGroups { get; set; } = new();
    public List<IpAnalysisItem> IpAnalyses { get; set; } = new();
    public List<UrlAnalysisItem> UrlAnalyses { get; set; } = new();
    public List<StatusCodeItem> StatusCodes { get; set; } = new();
    public List<LogSourceStatItem> SourceStats { get; set; } = new();

    public double WebErrorRate => WebLogsCount > 0 ? (Web4xxCount + Web5xxCount) * 100.0 / WebLogsCount : 0.0;
    public ThreatSeverity HighestSeverity =>
        CriticalGroupCount > 0 ? ThreatSeverity.Critical :
        HighGroupCount > 0 ? ThreatSeverity.High :
        MediumGroupCount > 0 ? ThreatSeverity.Medium :
        LowGroupCount > 0 ? ThreatSeverity.Low : ThreatSeverity.Info;
}
