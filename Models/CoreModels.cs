namespace LinuxThreatAnalyzer.Models;

public enum LogCategory
{
    All,
    WebApacheNginx,
    AuthSecurity,
    SystemDaemon,
    FtpService,
    RemoteVncIrc,
    SambaDatabase,
    VolatileSystem
}

public enum ThreatSeverity
{
    Critical = 4,
    High = 3,
    Medium = 2,
    Low = 1,
    Info = 0
}

public enum TimeReferenceMode
{
    ServerTime,
    LatestLogTime,
    LocalTime
}

public enum TimeRangePreset
{
    All,
    Last1Day,
    Last3Days,
    Last5Days,
    Last7Days,
    Last10Days,
    Last30Days,
    ExactDaysAgo,
    CustomRange
}

public class SshConnectionOptions
{
    public string Host { get; set; } = "192.168.133.128";
    public int Port { get; set; } = 22;
    public string Username { get; set; } = "msfadmin";
    public string Password { get; set; } = "msfadmin";
    public bool UseSudo { get; set; } = true;
    public string SudoPassword { get; set; } = "";
    public string? PrivateKeyPath { get; set; }
    public int TimeoutSeconds { get; set; } = 15;
    public int MaxLinesPerLog { get; set; } = 15000;
    public bool CollectVolatileSystemInfo { get; set; } = true;
    public bool CollectRotatedLogs { get; set; } = true;
    public string CustomExtraPaths { get; set; } = "";

    public string EffectiveSudoPassword => string.IsNullOrEmpty(SudoPassword) ? Password : SudoPassword;
}

public class LogPathCandidateGroup
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public LogCategory Category { get; set; }
    public string Description { get; set; } = "";
    public bool IsEnabled { get; set; } = true;
    public List<string> CandidatePaths { get; set; } = new();
    public List<string> GlobPatterns { get; set; } = new();
}

public class CollectedLogFile
{
    public string GroupId { get; set; } = "";
    public string GroupName { get; set; } = "";
    public LogCategory Category { get; set; }
    public string RemotePath { get; set; } = "";
    public bool Found { get; set; }
    public long SizeBytes { get; set; }
    public DateTime? LastModifiedUtc { get; set; }
    public int LineCount { get; set; }
    public string RawContent { get; set; } = "";
    public string? Note { get; set; }

    public string SizeFormatted => SizeBytes switch
    {
        >= 1024 * 1024 => $"{SizeBytes / (1024.0 * 1024.0):F1} MB",
        >= 1024 => $"{SizeBytes / 1024.0:F1} KB",
        _ => $"{SizeBytes} B"
    };

    public string CategoryDisplay => Category.ToKoreanLabel();
    public string StatusText => Found ? $"수집됨 ({LineCount:N0}줄)" : "미발견";
}

public static class EnumDisplayExtensions
{
    public static string ToKoreanLabel(this LogCategory category) => category switch
    {
        LogCategory.All => "전체",
        LogCategory.WebApacheNginx => "웹 서버 (Apache/Nginx)",
        LogCategory.AuthSecurity => "인증 · 로그인 (Auth/SSH)",
        LogCategory.SystemDaemon => "시스템 · 데몬 · 커널",
        LogCategory.FtpService => "FTP (vsftpd/ProFTPD)",
        LogCategory.RemoteVncIrc => "원격 GUI · IRC (VNC/Unreal)",
        LogCategory.SambaDatabase => "Samba · DB (PG/MySQL)",
        LogCategory.VolatileSystem => "휘발성 · 지속성 점검",
        _ => category.ToString()
    };

    public static string ToKoreanLabel(this ThreatSeverity severity) => severity switch
    {
        ThreatSeverity.Critical => "심각",
        ThreatSeverity.High => "높음",
        ThreatSeverity.Medium => "보통",
        ThreatSeverity.Low => "낮음",
        _ => "정보"
    };

    public static string ToKoreanShort(this DayOfWeek day) => day switch
    {
        DayOfWeek.Monday => "월",
        DayOfWeek.Tuesday => "화",
        DayOfWeek.Wednesday => "수",
        DayOfWeek.Thursday => "목",
        DayOfWeek.Friday => "금",
        DayOfWeek.Saturday => "토",
        DayOfWeek.Sunday => "일",
        _ => ""
    };
}
