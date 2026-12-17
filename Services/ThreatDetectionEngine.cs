using System.IO;
using System.Text.Json;
using System.Text.RegularExpressions;
using LinuxThreatAnalyzer.Models;

namespace LinuxThreatAnalyzer.Services;

public class ThreatDetectionEngine
{
    private sealed class BuiltinRule
    {
        public string Id { get; init; } = "";
        public string Category { get; init; } = "";
        public string TitleTemplate { get; init; } = "";
        public ThreatSeverity Severity { get; init; }
        public string Mitre { get; init; } = "";
        public Regex Pattern { get; init; } = null!;
        public Func<LogEntry, bool>? ScopePredicate { get; init; }
        public Func<LogEntry, string> TargetSelector { get; init; } = e => e.RawLine;
        public string Interpretation { get; init; } = "";
        public string Recommendation { get; init; } = "";
        public bool GroupByIp { get; init; } = true;
    }

    private readonly List<BuiltinRule> _builtinRules;

    public ThreatDetectionEngine()
    {
        _builtinRules = BuildBuiltinRules();
    }

    public static string GetRulesDirectory()
    {
        var dir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Rules");
        Directory.CreateDirectory(dir);
        return dir;
    }

    public List<CustomThreatRule> LoadCustomRules()
    {
        var list = new List<CustomThreatRule>();
        var dir = GetRulesDirectory();
        var defaultFile = Path.Combine(dir, "custom_rules.json");

        if (!File.Exists(defaultFile))
        {
            SeedDefaultCustomRules(defaultFile);
        }

        foreach (var file in Directory.GetFiles(dir, "*.json"))
        {
            try
            {
                var json = File.ReadAllText(file);
                var parsed = JsonSerializer.Deserialize<List<CustomThreatRule>>(json, new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                });
                if (parsed != null)
                {
                    list.AddRange(parsed.Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.Pattern)));
                }
            }
            catch
            {
                // Ignore malformed custom rule files safely
            }
        }

        return list;
    }

    private static void SeedDefaultCustomRules(string filePath)
    {
        var defaults = new List<CustomThreatRule>
        {
            new()
            {
                Id = "CUSTOM-LOG4SHELL",
                Name = "[CUSTOM-LOG4SHELL] JNDI/Log4j 원격 코드 실행 시도",
                Category = "원격 코드 실행(RCE)",
                Severity = "Critical",
                Pattern = @"(\$\{|%24%7b)\s*jndi\s*:|ldap://|ldaps://|rmi://",
                TargetField = "RawLine",
                MitreAttack = "T1190 Exploit Public-Facing Application (CVE-2021-44228)",
                Interpretation = "Apache Log4j JNDI Lookup 취약점(Log4Shell)을 악용하여 외부 LDAP/RMI 서버에서 악성 클래스를 로드·실행하려는 원격 코드 실행(RCE) 시도입니다.",
                Recommendation = "Log4j 버전을 최신(2.17.1+)으로 업데이트하고, 아웃바운드 LDAP/RMI(389, 636, 1099) 통신을 방화벽에서 차단하십시오."
            },
            new()
            {
                Id = "CUSTOM-SPRING4SHELL",
                Name = "[CUSTOM-SPRING4SHELL] Spring4Shell / Struts OGNL 익스플로잇 시도",
                Category = "원격 코드 실행(RCE)",
                Severity = "Critical",
                Pattern = @"class\.module\.classLoader|ognl\.OgnlContext|DEFAULT_MEMBER_ACCESS|java\.lang\.Runtime",
                TargetField = "RawLine",
                MitreAttack = "T1190 Exploit Public-Facing Application (CVE-2022-22965 / S2-045)",
                Interpretation = "Spring Framework(Spring4Shell) 또는 Apache Struts2 OGNL 표현식 주입을 통해 원격 서버에서 시스템 명령을 실행하거나 웹셸을 작성하려는 심각한 공격입니다.",
                Recommendation = "애플리케이션 프레임워크(Spring/Struts/Tomcat)를 즉시 패치하고, 공격자 IP를 차단하며 웹 루트에 생성된 비인가 JSP/클래스 파일을 점검하십시오."
            },
            new()
            {
                Id = "CUSTOM-SHELLSHOCK",
                Name = "[CUSTOM-SHELLSHOCK] Bash 환경변수 원격 코드 실행(Shellshock)",
                Category = "원격 코드 실행(RCE)",
                Severity = "Critical",
                Pattern = @"\(\)\s*\{\s*:;\s*\};|\(\)\s*\{\s*_\s*;\s*\}",
                TargetField = "RawLine",
                MitreAttack = "T1190 Exploit Public-Facing Application (CVE-2014-6271)",
                Interpretation = "HTTP 헤더(User-Agent 등)에 GNU Bash 함수 정의 구문 `() { :;};`을 삽입하여 CGI 스크립트 호출 시 임의 셸 명령을 실행하려는 Shellshock 공격입니다.",
                Recommendation = "GNU Bash를 패치 버전으로 업그레이드하고 불필요한 CGI(`/cgi-bin`) 모듈을 비활성화하십시오."
            }
        };

        var json = JsonSerializer.Serialize(defaults, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(filePath, json);
    }

    public (List<ThreatGroup> Groups, int CustomRulesCount) DetectThreats(
        List<LogEntry> filteredLogs,
        SystemInspectionSnapshot? snapshot,
        bool includeVolatileThreats)
    {
        // Clear previous tags on filtered entries
        foreach (var entry in filteredLogs)
        {
            entry.ThreatTags.Clear();
            entry.Severity = ThreatSeverity.Info;
        }

        var groups = new List<ThreatGroup>();
        var customRules = LoadCustomRules();

        // 1. Apply custom JSON rules first
        foreach (var rule in customRules)
        {
            Regex regex;
            try
            {
                regex = new Regex(rule.Pattern, RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromMilliseconds(250));
            }
            catch { continue; }

            var sev = ParseSeverity(rule.Severity);
            var matched = new List<LogEntry>();

            foreach (var entry in filteredLogs)
            {
                var target = rule.TargetField.ToLowerInvariant() switch
                {
                    "url" => entry.Url,
                    "useragent" => entry.UserAgent,
                    "message" => entry.Message,
                    _ => entry.RawLine
                };
                if (string.IsNullOrEmpty(target)) continue;

                try
                {
                    if (regex.IsMatch(target))
                    {
                        matched.Add(entry);
                        AddTag(entry, rule.Name, sev);
                    }
                }
                catch (RegexMatchTimeoutException) { }
            }

            if (matched.Count > 0)
            {
                foreach (var ipGroup in matched.GroupBy(m => string.IsNullOrEmpty(m.SourceIp) ? "식별 불가(로컬/미상)" : m.SourceIp))
                {
                    var logs = ipGroup.ToList();
                    groups.Add(CreateLogThreatGroup(
                        rule.Id, sev, rule.Category,
                        $"{rule.Name}: {ipGroup.Key}",
                        ipGroup.Key, rule.MitreAttack,
                        rule.Interpretation, rule.Recommendation, logs));
                }
            }
        }

        // 2. Apply built-in signature rules across Web & Linux logs
        foreach (var rule in _builtinRules)
        {
            var matched = new List<LogEntry>();
            foreach (var entry in filteredLogs)
            {
                if (rule.ScopePredicate != null && !rule.ScopePredicate(entry))
                    continue;

                var target = rule.TargetSelector(entry);
                if (string.IsNullOrEmpty(target)) continue;

                try
                {
                    if (rule.Pattern.IsMatch(target))
                    {
                        matched.Add(entry);
                        AddTag(entry, rule.Category, rule.Severity);
                    }
                }
                catch (RegexMatchTimeoutException) { }
            }

            if (matched.Count == 0) continue;

            if (rule.GroupByIp)
            {
                foreach (var ipGroup in matched.GroupBy(m => string.IsNullOrEmpty(m.SourceIp) ? "로컬/미상" : m.SourceIp))
                {
                    var logs = ipGroup.ToList();
                    groups.Add(CreateLogThreatGroup(
                        rule.Id, rule.Severity, rule.Category,
                        rule.TitleTemplate.Replace("{IP}", ipGroup.Key),
                        ipGroup.Key, rule.Mitre, rule.Interpretation, rule.Recommendation, logs));
                }
            }
            else
            {
                groups.Add(CreateLogThreatGroup(
                    rule.Id, rule.Severity, rule.Category,
                    rule.TitleTemplate.Replace("{IP}", "다수/시스템"),
                    string.Join(", ", matched.Select(m => m.SourceIp).Where(ip => !string.IsNullOrEmpty(ip)).Distinct().Take(3)),
                    rule.Mitre, rule.Interpretation, rule.Recommendation, matched));
            }
        }

        // 3. Behavioral / Threshold-based detectors (Web 404 scan, Traffic burst, SSH brute force)
        DetectBehavioralThreats(filteredLogs, groups);

        // 4. Volatile & Persistence threats from live system snapshot (processes, sockets, .rhosts, webshells)
        if (includeVolatileThreats && snapshot != null)
        {
            DetectVolatileAndPersistenceThreats(snapshot, filteredLogs, groups);
        }

        // Sort by Severity DESC, Live Volatile Critical First, Count DESC and assign Ranks
        var ordered = groups
            .OrderByDescending(g => g.Severity)
            .ThenByDescending(g => g.Severity == ThreatSeverity.Critical && g.RuleId.StartsWith("VOL-"))
            .ThenByDescending(g => g.Count)
            .ThenBy(g => g.Category)
            .ToList();

        for (int i = 0; i < ordered.Count; i++)
            ordered[i].Rank = i + 1;

        return (ordered, customRules.Count);
    }

    private void DetectBehavioralThreats(List<LogEntry> logs, List<ThreatGroup> groups)
    {
        var webLogs = logs.Where(l => l.IsWebLog && !string.IsNullOrEmpty(l.SourceIp)).ToList();

        // 404 Directory Scanning per IP
        foreach (var ipGroup in webLogs.Where(l => l.StatusCode == 404).GroupBy(l => l.SourceIp))
        {
            var list = ipGroup.ToList();
            var distinctUrls = list.Select(l => l.Url).Distinct().Count();
            if (list.Count >= 20 && distinctUrls >= 15)
            {
                foreach (var e in list) AddTag(e, "404 디렉터리 탐색", ThreatSeverity.High);
                groups.Add(CreateLogThreatGroup(
                    "BEH-WEB-404SCAN",
                    ThreatSeverity.High,
                    "정찰 / 디렉터리 열거",
                    $"다수 경로 탐색(404 스캔) 의심: {ipGroup.Key}",
                    ipGroup.Key,
                    "T1595.003 Active Scanning: Wordlist Scanning",
                    $"단일 출발지 IP({ipGroup.Key})에서 존재하지 않는 서로 다른 경로 {distinctUrls:N0}개에 대해 총 {list.Count:N0}건의 HTTP 404 응답이 발생했습니다. Gobuster, DirBuster, Nessus 등 자동화 도구를 이용한 숨겨진 관리자 페이지·백업 파일·웹셸 탐색(디렉터리 브루트포스) 행위입니다.",
                    "웹 방화벽(WAF) 또는 fail2ban을 통해 단시간 과다 404 유발 IP를 자동 차단하고, 동일 IP에서 HTTP 200/301/302로 성공한 경로가 있는지 교차 확인하십시오.",
                    list));
            }
        }

        // Burst Traffic (1-minute window >= 120 requests)
        foreach (var ipGroup in webLogs.Where(l => l.Timestamp.HasValue).GroupBy(l => l.SourceIp))
        {
            var byMinute = ipGroup
                .GroupBy(l => new DateTime(l.Timestamp!.Value.Year, l.Timestamp.Value.Month, l.Timestamp.Value.Day, l.Timestamp.Value.Hour, l.Timestamp.Value.Minute, 0))
                .Select(g => new { Minute = g.Key, Logs = g.ToList() })
                .Where(x => x.Logs.Count >= 120)
                .OrderByDescending(x => x.Logs.Count)
                .ToList();

            if (byMinute.Count > 0)
            {
                var peak = byMinute[0];
                var allBurstLogs = byMinute.SelectMany(x => x.Logs).ToList();
                foreach (var e in allBurstLogs) AddTag(e, "단시간 대량 요청", ThreatSeverity.High);

                groups.Add(CreateLogThreatGroup(
                    "BEH-WEB-BURST",
                    ThreatSeverity.High,
                    "비정상 트래픽 / DoS·스캔 급증",
                    $"단시간 대량 요청 급증(1분 내 최대 {peak.Logs.Count:N0}건): {ipGroup.Key}",
                    ipGroup.Key,
                    "T1498 Network Denial of Service / T1595 Active Scanning",
                    $"{ipGroup.Key}에서 {peak.Minute:yyyy-MM-dd HH:mm} 기준 1분 동안 {peak.Logs.Count:N0}건의 고속 웹 요청이 집중되었습니다(초당 약 {peak.Logs.Count / 60.0:F1}건). 자동화 취약점 스캐너 또는 서비스 거부(DoS) 부하 공격 징후입니다.",
                    "Rate Limiting(mod_evasive / nginx limit_req)을 적용하고 공격자 IP의 연결을 제한하십시오.",
                    allBurstLogs));
            }
        }

        // SSH Brute Force (>= 5 failures per IP)
        var sshFails = logs.Where(l =>
            l.Category == LogCategory.AuthSecurity &&
            Regex.IsMatch(l.RawLine, @"(Failed password|Invalid user|authentication failure|로그인 실패)", RegexOptions.IgnoreCase))
            .ToList();

        foreach (var ipGroup in sshFails.GroupBy(l => string.IsNullOrEmpty(l.SourceIp) ? "로컬/미상" : l.SourceIp))
        {
            var list = ipGroup.ToList();
            if (list.Count >= 5)
            {
                var sev = list.Count >= 20 ? ThreatSeverity.Critical : ThreatSeverity.High;
                foreach (var e in list) AddTag(e, "SSH 무차별 대입", sev);
                groups.Add(CreateLogThreatGroup(
                    "BEH-SSH-BRUTE",
                    sev,
                    "인증 공격 / 브루트포스",
                    $"인증 실패 다발(무차별 대입 공격 의심): {ipGroup.Key}",
                    ipGroup.Key,
                    "T1110.001 Brute Force: Password Guessing",
                    $"출발지 {ipGroup.Key}에서 총 {list.Count:N0}회의 인증 실패(Failed password / Invalid user)가 기록되었습니다. 사전 공격 또는 크리덴셜 스터핑을 통한 계정 탈취 시도입니다.",
                    "SSH 패스워드 인증을 비활성화하고 공개키 인증을 적용하며, fail2ban 및 방화벽 화이트리스트로 SSH(22) 접근을 통제하십시오.",
                    list));
            }
        }
    }

    private void DetectVolatileAndPersistenceThreats(
        SystemInspectionSnapshot snapshot,
        List<LogEntry> filteredLogs,
        List<ThreatGroup> groups)
    {
        // 1. Suspicious Live Processes (e.g. /GFUhPwHv Meterpreter PID 10214)
        var suspProcs = snapshot.Processes.Where(p => p.IsSuspicious).ToList();
        if (suspProcs.Count > 0)
        {
            var evidence = suspProcs.Select(p => $"PID {p.Pid} | USER={p.User} | STAT={p.Stat} | CMD={p.Command}  // {p.SuspiciousReason}").ToList();
            var suspPids = suspProcs.Select(p => p.Pid.ToString()).ToHashSet();
            var correlatedIp = snapshot.Sockets
                .Where(s => suspPids.Any(pid => s.PidProgram.StartsWith(pid + "/", StringComparison.Ordinal)) &&
                            !string.IsNullOrEmpty(s.ForeignAddress) && !s.ForeignAddress.StartsWith("0.0.0.0") && !s.ForeignAddress.StartsWith(":::"))
                .Select(s => LogParserEngine.ExtractFirstIp(s.ForeignAddress))
                .FirstOrDefault(ip => !string.IsNullOrEmpty(ip))
                ?? snapshot.Sockets
                    .Where(s => s.IsSuspicious && !string.IsNullOrEmpty(s.ForeignAddress) && !s.ForeignAddress.StartsWith("0.0.0.0") && !s.ForeignAddress.StartsWith(":::"))
                    .Select(s => LogParserEngine.ExtractFirstIp(s.ForeignAddress))
                    .FirstOrDefault(ip => !string.IsNullOrEmpty(ip))
                ?? snapshot.TargetHost;

            groups.Add(new ThreatGroup
            {
                RuleId = "VOL-PROC-MALWARE",
                Severity = ThreatSeverity.Critical,
                Category = "실시간 악성 프로세스 / 백도어",
                Title = $"메모리 상주 의심 악성 프로세스 탐지 ({suspProcs.Count}건): {suspProcs[0].Command.Trim()}",
                AttackerIp = correlatedIp,
                TargetPathOrService = string.Join(", ", suspProcs.Select(p => $"PID {p.Pid} ({p.User}): {p.Command.Trim()}")),
                LogSourcesSummary = "휘발성 점검 (ps auxwwf)",
                MitreAttack = "T1059 Command and Scripting Interpreter / T1543 Persistence",
                StatusOrStateSummary = $"활성 프로세스 {suspProcs.Count}건 (ROOT 권한 포함)",
                Count = suspProcs.Count,
                FirstSeen = snapshot.ServerLocalTime ?? snapshot.CollectedAtLocal,
                LastSeen = snapshot.ServerLocalTime ?? snapshot.CollectedAtLocal,
                Interpretation = "현재 대상 리눅스 서버 메모리에 비정상 경로(/, /tmp, /dev/shm)에서 실행된 정체불명의 바이너리 또는 리버스 셸/백도어 프로세스가 실시간으로 상주하고 있습니다. 특히 root 권한으로 실행되며 Nice 값이 상속된 경우 vsftpd·xinetd 등 취약 서비스 익스플로잇 직후 드롭된 Meterpreter/백도어일 가능성이 매우 높습니다.",
                Recommendation = "포렌식 증거 보전(/proc/<PID> 덤프, 바이너리 해시 추출 및 격리 백업)을 수행한 직후 해당 프로세스를 `kill -9`로 종료하고, 실행 바이너리 삭제 및 연관 C2 IP를 방화벽(iptables)에서 즉시 차단하십시오.",
                EvidenceLines = evidence
            });
        }

        // 2. Backdoor / High-Risk Listening or Active Sockets (e.g. TCP 6200, 4444, 1524)
        var backdoorSockets = snapshot.Sockets
            .Where(s => s.IsSuspicious && Regex.IsMatch(s.LocalAddress + " " + s.ForeignAddress, @":(6200|4444|1524|31337)\b"))
            .ToList();

        if (backdoorSockets.Count > 0)
        {
            var extIp = backdoorSockets
                .Select(s => LogParserEngine.ExtractFirstIp(s.ForeignAddress))
                .FirstOrDefault(ip => !string.IsNullOrEmpty(ip) && ip != "127.0.0.1") ?? "0.0.0.0 (LISTEN)";

            groups.Add(new ThreatGroup
            {
                RuleId = "VOL-NET-BACKDOOR",
                Severity = ThreatSeverity.Critical,
                Category = "백도어 포트 / C2 네트워크 소켓",
                Title = $"알려진 백도어·C2 포트 활성 탐지 (TCP 6200/4444/1524 등)",
                AttackerIp = extIp,
                TargetPathOrService = string.Join(" | ", backdoorSockets.Select(s => $"{s.LocalAddress} -> {s.ForeignAddress} ({s.State}, {s.PidProgram})")),
                LogSourcesSummary = "휘발성 점검 (netstat / ss -antup)",
                MitreAttack = "T1571 Non-Standard Port / T1095 Non-Application Layer Protocol",
                StatusOrStateSummary = $"위험 소켓 {backdoorSockets.Count}건 활성",
                Count = backdoorSockets.Count,
                FirstSeen = snapshot.ServerLocalTime ?? snapshot.CollectedAtLocal,
                LastSeen = snapshot.ServerLocalTime ?? snapshot.CollectedAtLocal,
                Interpretation = "vsftpd 2.3.4 백도어 포트(TCP 6200), Ingreslock 루트 백도어(TCP 1524), 또는 Metasploit C2 포트(TCP 4444)가 현재 네트워크 소켓에 열려 있거나 외부 공격자와 연결 흔적이 남아 있습니다. 서버가 이미 외부 공격자에 의해 원격 제어되고 있을 위험이 극히 높습니다.",
                Recommendation = "해당 포트를 점유한 프로세스(PID)를 확인하여 증거 보전 후 즉시 종료하고, 취약 서비스(vsftpd 2.3.4, inetd/ingreslock 등)를 영구 비활성화 및 패치하십시오.",
                EvidenceLines = backdoorSockets.Select(s => $"{s.Protocol} {s.LocalAddress} -> {s.ForeignAddress} [{s.State}] {s.PidProgram} // {s.SuspiciousReason}").ToList()
            });
        }

        // 3. Critical/High Persistence Findings (.rhosts + +, root binaries, webshells, ld.so.preload)
        var badPersist = snapshot.PersistenceChecks.Where(c => c.Severity >= ThreatSeverity.High).ToList();
        foreach (var p in badPersist)
        {
            groups.Add(new ThreatGroup
            {
                RuleId = $"VOL-PERSIST-{p.CheckName.GetHashCode():X}",
                Severity = p.Severity,
                Category = "지속성 / 취약 신뢰 설정",
                Title = $"{p.CheckName}: {p.Status}",
                AttackerIp = snapshot.TargetHost,
                TargetPathOrService = p.TargetPath,
                LogSourcesSummary = "시스템 설정 · 파일시스템 점검",
                MitreAttack = "T1098 Account Manipulation / T1505 Server Software Component",
                StatusOrStateSummary = p.Status,
                Count = 1,
                FirstSeen = snapshot.ServerLocalTime ?? snapshot.CollectedAtLocal,
                LastSeen = snapshot.ServerLocalTime ?? snapshot.CollectedAtLocal,
                Interpretation = p.Detail,
                Recommendation = "비인가 신뢰 설정(/root/.rhosts, /etc/hosts.equiv)을 즉시 삭제하고, 웹셸 의심 파일 및 루트 경로의 비인가 바이너리를 격리·제거하십시오.",
                EvidenceLines = new List<string> { $"[{p.CheckName}] {p.TargetPath} -> {p.Status}", p.Detail }
            });
        }
    }

    private static ThreatGroup CreateLogThreatGroup(
        string ruleId,
        ThreatSeverity severity,
        string category,
        string title,
        string attackerIp,
        string mitre,
        string interpretation,
        string recommendation,
        List<LogEntry> logs)
    {
        var timed = logs.Where(l => l.Timestamp.HasValue).OrderBy(l => l.Timestamp).ToList();
        var first = timed.FirstOrDefault()?.Timestamp;
        var last = timed.LastOrDefault()?.Timestamp;

        // Target Path or Service summary
        string targetSummary;
        var webUrls = logs.Where(l => !string.IsNullOrEmpty(l.Url))
            .GroupBy(l => l.Url)
            .OrderByDescending(g => g.Count())
            .Take(5)
            .Select(g => g.Key)
            .ToList();

        if (webUrls.Count > 0)
        {
            targetSummary = string.Join(", ", webUrls);
        }
        else
        {
            var services = logs.Select(l => l.Service).Where(s => !string.IsNullOrEmpty(s)).Distinct().Take(5);
            var users = logs.Select(l => l.Username).Where(u => !string.IsNullOrEmpty(u)).Distinct().Take(5).ToList();
            targetSummary = string.Join(", ", services) + (users.Count > 0 ? $" (계정: {string.Join(", ", users)})" : "");
        }

        // HTTP status or service event summary
        var statusGroups = logs.Where(l => l.StatusCode.HasValue)
            .GroupBy(l => l.StatusCode!.Value)
            .OrderByDescending(g => g.Count())
            .Select(g => $"HTTP {g.Key} ({g.Count():N0}건)")
            .ToList();

        var statusSummary = statusGroups.Count > 0
            ? string.Join(", ", statusGroups)
            : $"{string.Join(", ", logs.Select(l => l.Service).Where(s => !string.IsNullOrEmpty(s)).Distinct().Take(4))} 이벤트 {logs.Count:N0}건";

        var sources = string.Join(", ", logs.Select(l => l.ShortSourceFile).Distinct().Take(4));

        return new ThreatGroup
        {
            RuleId = ruleId,
            Severity = severity,
            Category = category,
            Title = title,
            AttackerIp = string.IsNullOrWhiteSpace(attackerIp) ? "로컬/미상" : attackerIp,
            TargetPathOrService = string.IsNullOrWhiteSpace(targetSummary) ? "-" : targetSummary,
            LogSourcesSummary = sources,
            MitreAttack = mitre,
            StatusOrStateSummary = statusSummary,
            Count = logs.Count,
            FirstSeen = first,
            LastSeen = last,
            Interpretation = interpretation,
            Recommendation = recommendation,
            MatchedLogs = logs,
            EvidenceLines = logs.Take(12).Select(l => $"[{l.TimestampText}] ({l.ShortSourceFile}) {l.RawLine}").ToList()
        };
    }

    private static void AddTag(LogEntry entry, string tag, ThreatSeverity severity)
    {
        if (!entry.ThreatTags.Contains(tag))
            entry.ThreatTags.Add(tag);
        if (severity > entry.Severity)
            entry.Severity = severity;
    }

    private static ThreatSeverity ParseSeverity(string? value) => (value ?? "").ToLowerInvariant() switch
    {
        "critical" or "심각" => ThreatSeverity.Critical,
        "high" or "높음" => ThreatSeverity.High,
        "medium" or "보통" => ThreatSeverity.Medium,
        "low" or "낮음" => ThreatSeverity.Low,
        _ => ThreatSeverity.Info
    };

    private static List<BuiltinRule> BuildBuiltinRules()
    {
        var opts = RegexOptions.IgnoreCase | RegexOptions.Compiled;
        var timeout = TimeSpan.FromMilliseconds(250);

        return new List<BuiltinRule>
        {
            // ===== LINUX INTRUSION & SERVICE EXPLOIT RULES =====
            new()
            {
                Id = "LNX-RSH-ROOT",
                Category = "무인증 원격 로그인(rsh/rlogin)",
                TitleTemplate = "rsh/rlogin 무인증 ROOT 원격 세션 획득: {IP}",
                Severity = ThreatSeverity.Critical,
                Mitre = "T1021 Remote Services / T1078 Valid Accounts",
                ScopePredicate = e => e.Category == LogCategory.AuthSecurity || e.Category == LogCategory.SystemDaemon,
                Pattern = new Regex(@"(ROOT LOGIN\s+on|pam_rhosts.*allowed|session opened for user root.*(rlogin|rsh|login)|rshd.*root\s+as\s+root|in\.rshd.*cmd=)", opts, timeout),
                Interpretation = "레거시 원격 명령 서비스(rsh/rlogin/rexec) 또는 `/root/.rhosts`의 `+ +` 설정을 악용하여 패스워드 인증 없이 최고 관리자(root) 셸에 원격 접속한 중대한 침해 사고입니다.",
                Recommendation = "rsh-server/rlogin/rexec 데몬을 즉시 중지·제거하고 `/root/.rhosts` 및 `/etc/hosts.equiv` 파일을 삭제하십시오."
            },
            new()
            {
                Id = "LNX-RSH-PROBE",
                Category = "레거시 원격 서비스 접근(rsh/rlogin)",
                TitleTemplate = "rsh/rlogin/rexec 원격 접속 시도 및 스캔: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1021 Remote Services / T1595 Active Scanning",
                ScopePredicate = e => e.Category == LogCategory.AuthSecurity || e.Category == LogCategory.SystemDaemon,
                Pattern = new Regex(@"(in\.rlogind|in\.rshd|in\.rexecd|rlogind\[|rshd\[)", opts, timeout),
                Interpretation = "TCP 512/513/514(rexec/rlogin/rsh) 레거시 원격 서비스에 대한 외부 접속 또는 취약점 스캔 흔적이 탐지되었습니다.",
                Recommendation = "inetd/xinetd에서 rsh/rlogin/rexec 서비스를 비활성화하고 포트를 차단하십시오."
            },
            new()
            {
                Id = "LNX-DISTCC-RCE",
                Category = "원격 코드 실행(DistCC RCE)",
                TitleTemplate = "DistCC 2.18.3 원격 명령 실행(CVE-2004-2687): {IP}",
                Severity = ThreatSeverity.Critical,
                Mitre = "T1190 Exploit Public-Facing Application (CVE-2004-2687)",
                ScopePredicate = e => e.Category == LogCategory.SystemDaemon,
                Pattern = new Regex(@"distccd.*(\bsh\b|\bbash\b|main\.c|nmap\.c|\bid\b|completed ok|exec|jndi|wget|curl)", opts, timeout),
                Interpretation = "분산 컴파일 데몬(distccd, TCP 3632)이 인증 없이 외부 컴파일 명령을 수락하는 취약점(CVE-2004-2687)이 악용되었습니다. Metasploit의 `distcc_exec` 모듈은 `sh main.c` 형태로 셸 명령을 원격 실행하며, Nmap NSE 스크립트는 `cc nmap.c`로 취약 여부를 검증합니다.",
                Recommendation = "distccd 서비스를 즉시 중지하고 TCP 3632 포트를 방화벽에서 차단하십시오. 동일 시간대 `/tmp` 및 프로세스 트리의 잔여 악성코드를 점검하십시오."
            },
            new()
            {
                Id = "LNX-VNC-AUTH",
                Category = "원격 GUI 침투(VNC)",
                TitleTemplate = "VNC 원격 데스크톱 인증 통과 / 조작 흔적: {IP}",
                Severity = ThreatSeverity.Critical,
                Mitre = "T1021.005 Remote Services: VNC",
                ScopePredicate = e => e.Category == LogCategory.RemoteVncIrc,
                Pattern = new Regex(@"(Full-control authentication passed|Got connection from client|Client .* gone|authentication failed)", opts, timeout),
                Interpretation = "공격자가 취약한/기본 VNC 비밀번호로 TCP 5900번 포트에 접속하여 Root X11 데스크톱 환경(GUI)의 전체 제어 권한을 획득하거나 접속을 시도했습니다. 키보드·마우스 입력 이벤트가 동반된 경우 실제 대화형 명령 실행이 이루어진 침해 확정 상태입니다.",
                Recommendation = "VNC 비밀번호를 즉시 변경하거나 외부 노출(0.0.0.0:5900)을 차단하고 SSH 터널링 기반으로만 제한하십시오."
            },
            new()
            {
                Id = "LNX-VSFTPD-ACTIVITY",
                Category = "FTP 백도어 / 익명 접속(vsftpd)",
                TitleTemplate = "vsftpd 접속·백도어 트리거 의심 및 익명 로그인: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1190 Exploit Public-Facing Application (CVE-2011-2523)",
                ScopePredicate = e => e.Category == LogCategory.FtpService && e.Service == "vsftpd",
                Pattern = new Regex(@"(CONNECT:\s*Client|OK LOGIN.*anonymous|FAIL LOGIN|:\))", opts, timeout),
                Interpretation = "vsftpd 서비스에서 외부 IP 접속, 익명(anonymous) 로그인 성공 또는 로그인 실패 이력이 탐지되었습니다. 특히 vsftpd 2.3.4 버전에서는 사용자명에 `:)` 문자열을 삽입하면 TCP 6200번 루트 백도어 셸이 열리며, 해당 시각 직후 악성 프로세스(/GFUhPwHv 등)가 생성되는 패턴을 보입니다.",
                Recommendation = "vsftpd 버전을 점검하여 2.3.4 등 취약 버전을 즉시 업그레이드하고, 익명 FTP 로그인을 비활성화하며 동일 시점의 TCP 6200 포트 및 프로세스를 교차 검증하십시오."
            },
            new()
            {
                Id = "LNX-UNREALIRC",
                Category = "IRC 백도어 의심(UnrealIRCd)",
                TitleTemplate = "UnrealIRCd 외부 접속 / 백도어(CVE-2010-2075) 탐색: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1190 Exploit Public-Facing Application (CVE-2010-2075)",
                ScopePredicate = e => e.Category == LogCategory.RemoteVncIrc && e.Service == "unrealircd",
                Pattern = new Regex(@"(Connect|Client connecting|Client exiting|Disconnect)", opts, timeout),
                Interpretation = "외부 IP가 UnrealIRCd(TCP 6667) 서버에 접속 및 종료한 기록입니다. UnrealIRCd 3.2.8.1에는 `AB;` 프리픽스로 임의 시스템 명령을 실행하는 공급망 백도어(CVE-2010-2075)가 내장되어 있어 공격자들이 초기 침투 수단으로 빈번히 악용합니다.",
                Recommendation = "불필요한 IRC 데몬을 즉시 중지·삭제하고 방화벽에서 TCP 6667 포트를 차단하십시오."
            },
            new()
            {
                Id = "LNX-PROFTPD-SMB-DB",
                Category = "서비스 취약점 프로브(FTP/SMB/TFTP/DB)",
                TitleTemplate = "FTP/Samba/TFTP/DB 취약점 공격 및 비정상 접근: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1190 / T1021 Exploit Network Services",
                ScopePredicate = e => e.Category is LogCategory.FtpService or LogCategory.SambaDatabase or LogCategory.SystemDaemon,
                Pattern = new Regex(@"(jndi:|/etc/passwd|in\.tftpd.*RRQ|authentication failed|password authentication failed|nohup|usermap|AJP|IllegalArgumentException|invalid startup packet)", opts, timeout),
                Interpretation = "ProFTPD, Samba(SMB), TFTP, Tomcat AJP, PostgreSQL 등 네트워크 서비스에 대해 Log4Shell 페이로드 주입, TFTP를 통한 `/etc/passwd` 탈취 시도, 비정상 프로토콜/인증 프로브가 수행되었습니다.",
                Recommendation = "외부 노출된 레거시 파일공유·DB·TFTP·AJP 포트를 방화벽으로 차단하고 서비스별 최신 보안 패치를 적용하십시오."
            },
            new()
            {
                Id = "LNX-PRIV-ESC",
                Category = "계정 변경 / 권한 상승",
                TitleTemplate = "계정 생성·권한 상승 또는 root 로그인 이벤트: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1548 Abuse Elevation Control Mechanism / T1136 Create Account",
                ScopePredicate = e => e.Category == LogCategory.AuthSecurity,
                Pattern = new Regex(@"(useradd|adduser|usermod|passwd.*changed|Accepted (password|publickey) for root|로그인 성공 user=root|COMMAND=.*(/bin/sh|/bin/bash|passwd|shadow|visudo))", opts, timeout),
                Interpretation = "루트(root) 계정 원격 로그인 성공, 신규 계정 생성/수정, 또는 권한 상승 명령 실행이 탐지되었습니다. 비인가 관리자의 접속 여부와 정당한 작업 시간대인지 확인이 필요합니다.",
                Recommendation = "sshd_config에서 `PermitRootLogin no`로 설정하고, `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` 변경 이력을 감사하십시오."
            },

            // ===== WEB / APACHE / NGINX THREAT RULES =====
            new()
            {
                Id = "WEB-RCE-CMD",
                Category = "원격 코드 실행(RCE)",
                TitleTemplate = "원격 코드 실행(RCE) / 악성코드 다운로드·명령 주입: {IP}",
                Severity = ThreatSeverity.Critical,
                Mitre = "T1190 Exploit Public-Facing Application / T1059 Command Interpreter",
                ScopePredicate = e => e.Category == LogCategory.WebApacheNginx,
                Pattern = new Regex(@"((wget|curl)\s+https?://|allow_url_include|auto_prepend_file|php://input|passthru\(|shell_exec\(|system\(|exec\(|/bin/(ba)?sh|cmd\.exe|powershell|\bnc\s+-[el]|%3b\s*(id|whoami|uname|cat)|;\s*(id|whoami|uname|cat\s+/etc))", opts, timeout),
                Interpretation = "웹 요청 파라미터 또는 PHP-CGI/CGI 취약점을 통해 원격 OS 명령어 실행(RCE) 또는 외부 악성코드 다운로드(wget/curl)를 시도한 심각한 공격입니다.",
                Recommendation = "해당 URL의 웹 애플리케이션 입력 검증을 보강하고 PHP 위험 함수(`exec`, `system`, `shell_exec`)를 `disable_functions`로 차단하며, HTTP 200 응답 건이 있다면 즉시 서버 침해 여부를 점검하십시오."
            },
            new()
            {
                Id = "WEB-SQLI",
                Category = "SQL 인젝션(SQLi)",
                TitleTemplate = "SQL 인젝션 데이터베이스 침투 시도: {IP}",
                Severity = ThreatSeverity.Critical,
                Mitre = "T1190 Exploit Public-Facing Application",
                ScopePredicate = e => e.Category == LogCategory.WebApacheNginx,
                Pattern = new Regex(@"(union(\s+|%20|\+)+all(\s+|%20|\+)+select|union(\s+|%20|\+)+select|information_schema|sleep\(\d+\)|benchmark\(|(\bor\b|\band\b)(\s+|%20|\+)+['""]?1['""]?=['""]?1|waitfor(\s+|%20|\+)+delay|load_file\(|into(\s+|%20|\+)+outfile)", opts, timeout),
                Interpretation = "URL 쿼리 스트링에 SQL 구문(`UNION SELECT`, `information_schema`, `SLEEP`, `OR 1=1`)을 주입하여 데이터베이스 인증 우회 또는 민감 데이터 유출을 시도한 공격입니다.",
                Recommendation = "모든 SQL 쿼리에 Prepared Statement(매개변수화 쿼리)를 적용하고 DB 계정 권한을 최소화하십시오."
            },
            new()
            {
                Id = "WEB-WEBSHELL",
                Category = "웹셸 의심",
                TitleTemplate = "웹셸(WebShell) 접근 또는 실행 시도: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1505.003 Server Software Component: Web Shell",
                ScopePredicate = e => e.Category == LogCategory.WebApacheNginx,
                TargetSelector = e => e.Url + " " + e.Message,
                Pattern = new Regex(@"(shell\.php|c99\.php|r57\.php|b374k|webshell|cmd\.php|cmd\.jsp|wso\.php|up\.php|backdoor\.php|hackable/uploads/.*\.php)", opts, timeout),
                Interpretation = "공격자가 업로드한 웹셸(`shell.php`, `c99.php` 등) 경로로 접근하거나 알려진 웹셸 파일명을 탐색한 기록입니다. 특히 HTTP 200 응답이 발생한 경우 실제 웹셸이 서버에 존재하여 실행되었을 가능성이 매우 높습니다.",
                Recommendation = "업로드 디렉터리(`/var/www/.../uploads`)의 스크립트 실행 권한을 제거하고, 탐지된 웹셸 파일을 즉시 격리·삭제하십시오."
            },
            new()
            {
                Id = "WEB-LFI-TRAVERSAL",
                Category = "경로 탐색 / LFI",
                TitleTemplate = "디렉터리 경로 탐색(Path Traversal / LFI) 시도: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1083 File and Directory Discovery / T1190",
                ScopePredicate = e => e.Category == LogCategory.WebApacheNginx,
                Pattern = new Regex(@"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|%252e%252e|/etc/passwd|/etc/shadow|/proc/self/environ|php://filter|boot\.ini|win\.ini)", opts, timeout),
                Interpretation = "상위 디렉터리 이동 문자열(`../`, `%2e%2e`)을 악용하여 웹 루트 외부의 시스템 핵심 파일(`/etc/passwd`, `/etc/shadow`, 설정 파일 등)을 열람하려는 로컬 파일 포함(LFI) 및 경로 탐색 공격입니다.",
                Recommendation = "파일 경로 입력값에 대해 화이트리스트 기반 검증을 적용하고 `../` 및 null-byte 문자를 원천 차단하십시오."
            },
            new()
            {
                Id = "WEB-XSS",
                Category = "XSS 공격",
                TitleTemplate = "크로스사이트 스크립팅(XSS) 페이로드 탐지: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1059.007 Command and Scripting Interpreter: JavaScript",
                ScopePredicate = e => e.Category == LogCategory.WebApacheNginx,
                Pattern = new Regex(@"(<script|%3cscript|javascript:|onerror\s*=|onload\s*=|alert\(|document\.cookie|%3csvg|%3cimg[^>]+onerror)", opts, timeout),
                Interpretation = "웹 요청에 악성 JavaScript 페이로드(`<script>`, `onerror=`, `alert(`)를 삽입하여 사용자 브라우저 세션 탈취 또는 악성 리다이렉션을 시도한 XSS 공격입니다.",
                Recommendation = "출력 시 HTML 인코딩(Escape)을 적용하고 Content-Security-Policy(CSP) 및 HttpOnly 쿠키 속성을 활성화하십시오."
            },
            new()
            {
                Id = "WEB-SCANNER",
                Category = "취약점 스캐너",
                TitleTemplate = "자동화 취약점 스캐너 도구 활동 탐지: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1595.002 Active Scanning: Vulnerability Scanning",
                ScopePredicate = e => e.Category == LogCategory.WebApacheNginx,
                TargetSelector = e => e.UserAgent + " " + e.Url,
                Pattern = new Regex(@"(nessus|gobuster|nmap scripting engine|nikto|sqlmap|dirbuster|wpscan|acunetix|hydra|wfuzz|ffuf|masscan|zgrab|metasploit|burp|havij|netsparker)", opts, timeout),
                Interpretation = "User-Agent 또는 요청 패턴에서 Nessus, Gobuster, Nmap NSE, Nikto, sqlmap 등 자동화 취약점 점검·공격 스캐너의 활동이 식별되었습니다. 본 공격 직전의 사전 정찰(Reconnaissance) 단계로 해석됩니다.",
                Recommendation = "스캐너 출발지 IP가 인가된 보안 점검 장비가 아닌 경우 즉시 차단하고, 스캔 이후 후속 익스플로잇 요청이 이어졌는지 타임라인을 추적하십시오."
            },
            new()
            {
                Id = "WEB-DANGEROUS-METHOD",
                Category = "위험 HTTP 메서드",
                TitleTemplate = "비정상/위험 HTTP 메서드 사용 탐지: {IP}",
                Severity = ThreatSeverity.High,
                Mitre = "T1190 Exploit Public-Facing Application",
                ScopePredicate = e => e.IsWebLog,
                TargetSelector = e => e.HttpMethod,
                Pattern = new Regex(@"^(PUT|DELETE|TRACE|TRACK|PROPFIND|MKCOL|COPY|MOVE|CONNECT)$", opts, timeout),
                Interpretation = "일반 웹 브라우징에 불필요한 `PUT`, `DELETE`, `TRACE`, `PROPFIND`(WebDAV) 등의 HTTP 메서드가 요청되었습니다. WebDAV(/dav)를 통한 악성 파일 업로드나 XST(Cross-Site Tracing) 공격에 악용될 수 있습니다.",
                Recommendation = "웹 서버 설정에서 `GET`, `POST`, `HEAD` 외 불필요한 HTTP 메서드와 WebDAV 모듈을 비활성화하십시오."
            },
            new()
            {
                Id = "WEB-ADMIN-CMS",
                Category = "관리자/CMS 탐색",
                TitleTemplate = "관리자 페이지 및 CMS 취약 경로 탐색: {IP}",
                Severity = ThreatSeverity.Medium,
                Mitre = "T1595 Active Scanning",
                ScopePredicate = e => e.IsWebLog,
                TargetSelector = e => e.Url,
                Pattern = new Regex(@"^/(phpmyadmin|pma|wp-admin|wp-login\.php|manager/html|admin|administrator|twiki|dvwa|mutillidae|dav|cgi-bin|tikiwiki|webdav)", opts, timeout),
                Interpretation = "phpMyAdmin, 관리자 콘솔, Tomcat Manager, WebDAV, 취약 웹 앱(TWiki/DVWA/CGI) 등 공격 표면이 넓은 경로에 대한 집중 접근이 탐지되었습니다.",
                Recommendation = "관리자 및 DB 관리 페이지는 내부망 IP 또는 VPN에서만 접근 가능하도록 접근 제어를 설정하십시오."
            },
            new()
            {
                Id = "WEB-SENSITIVE-FILE",
                Category = "민감 파일 노출/탐색",
                TitleTemplate = "민감 설정·백업 파일 탐색/노출 의심: {IP}",
                Severity = ThreatSeverity.Medium,
                Mitre = "T1592 Gather Victim Host Information",
                ScopePredicate = e => e.IsWebLog,
                TargetSelector = e => e.Url,
                Pattern = new Regex(@"(\.env|\.git/|\.svn/|\.htaccess|\.htpasswd|phpinfo\.php|config\.php\.bak|backup\.sql|dump\.sql|\.swp$|\.bak$|web\.config|server-status)", opts, timeout),
                Interpretation = "`phpinfo.php`, `.env`, `.git`, 백업 파일(`.bak`, `.sql`) 등 서버 환경정보 및 자격 증명이 노출될 수 있는 민감 파일에 대한 탐색이 감지되었습니다.",
                Recommendation = "`phpinfo.php` 및 백업 파일을 웹 루트에서 즉시 제거하고, 웹 서버 설정에서 점(.)으로 시작하는 숨김 파일 접근을 전면 차단하십시오."
            }
        };
    }
}
