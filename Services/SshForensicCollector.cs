using System.Globalization;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using LinuxThreatAnalyzer.Models;
using Renci.SshNet;

namespace LinuxThreatAnalyzer.Services;

public class CollectionProgress
{
    public int Percent { get; set; }
    public string Stage { get; set; } = "";
    public string Detail { get; set; } = "";
}

public class SshForensicCollector
{
    private static readonly Regex RegexPortExtract = new(@":(\d+)$", RegexOptions.Compiled);

    public async Task<(bool Success, string Message)> TestConnectionAsync(SshConnectionOptions options, CancellationToken ct = default)
    {
        return await Task.Run(() =>
        {
            try
            {
                using var client = CreateClient(options);
                client.Connect();
                if (!client.IsConnected)
                    return (false, "SSH 연결에 실패했습니다.");

                var whoami = RunRawCommand(client, "id; hostname; date -u '+%Y-%m-%d %H:%M:%S UTC'", 10);
                var sudoNote = "";
                if (options.UseSudo && !string.Equals(options.Username, "root", StringComparison.OrdinalIgnoreCase))
                {
                    var sudoCheck = RunPrivilegedCommand(client, options, "id -u", 10);
                    sudoNote = sudoCheck.Trim() == "0"
                        ? " | sudo root 권한 확인됨"
                        : " | 경고: sudo root 권한 확인 실패 (비밀번호 확인 필요)";
                }

                client.Disconnect();
                var summary = whoami.Replace("\r", "").Replace("\n", " / ").Trim();
                return (true, $"연결 성공: {summary}{sudoNote}");
            }
            catch (Exception ex)
            {
                return (false, $"연결 실패: {ex.Message}");
            }
        }, ct);
    }

    public async Task<SystemInspectionSnapshot> CollectAllAsync(
        SshConnectionOptions options,
        List<LogPathCandidateGroup> candidateGroups,
        IProgress<CollectionProgress>? progress = null,
        CancellationToken ct = default)
    {
        return await Task.Run(() =>
        {
            var snapshot = new SystemInspectionSnapshot
            {
                TargetHost = options.Host,
                CollectedAtLocal = DateTime.Now,
                CollectedAtUtc = DateTime.UtcNow
            };

            progress?.Report(new CollectionProgress
            {
                Percent = 5,
                Stage = "SSH 연결 중...",
                Detail = $"{options.Username}@{options.Host}:{options.Port} 에 접속하고 있습니다."
            });

            using var client = CreateClient(options);
            client.Connect();
            ct.ThrowIfCancellationRequested();

            // 1. System baseline & clock skew check
            progress?.Report(new CollectionProgress
            {
                Percent = 12,
                Stage = "시스템 기준선 및 시각 정보 수집",
                Detail = "호스트명, 커널, 서버 시각(시계 오차 판별), 네트워크 인터페이스 정보를 수집합니다."
            });

            var baselineCmd =
                "echo '@@EPOCH@@'; date +%s; " +
                "echo '@@LOCAL@@'; date '+%Y-%m-%d %H:%M:%S'; " +
                "echo '@@UTC@@'; date -u '+%Y-%m-%d %H:%M:%S'; " +
                "echo '@@HOST@@'; hostname; " +
                "echo '@@UNAME@@'; uname -a; " +
                "echo '@@OS@@'; (cat /etc/os-release 2>/dev/null | grep -E '^(PRETTY_NAME|NAME|VERSION)=' || cat /etc/lsb-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null || cat /etc/issue 2>/dev/null | head -n 2); " +
                "echo '@@UPTIME@@'; uptime; " +
                "echo '@@NET@@'; (ip -4 addr 2>/dev/null || ifconfig -a 2>/dev/null)";

            snapshot.RawSystemBaseline = RunRawCommand(client, baselineCmd, 15);
            ParseSystemBaseline(snapshot);
            ct.ThrowIfCancellationRequested();

            // 2. Volatile system evidence & persistence checks
            if (options.CollectVolatileSystemInfo)
            {
                progress?.Report(new CollectionProgress
                {
                    Percent = 22,
                    Stage = "휘발성 증거 수집 (프로세스 · 네트워크 소켓)",
                    Detail = "실행 중인 프로세스(ps auxwwf)와 오픈 포트/연결 소켓(ss/netstat)을 점검합니다."
                });

                snapshot.RawProcessOutput = RunPrivilegedCommand(client, options, "ps auxwwf 2>/dev/null || ps aux 2>/dev/null", 20);
                snapshot.Processes = ParseProcesses(snapshot.RawProcessOutput);

                snapshot.RawSocketOutput = RunPrivilegedCommand(client, options, "netstat -antup 2>/dev/null || ss -antup 2>/dev/null", 20);
                snapshot.Sockets = ParseSockets(snapshot.RawSocketOutput);

                ct.ThrowIfCancellationRequested();

                progress?.Report(new CollectionProgress
                {
                    Percent = 32,
                    Stage = "로그인 이력 및 지속성(Persistence) 점검",
                    Detail = "last/lastb, .rhosts, hosts.equiv, authorized_keys, crontab, rc.local, 최근 변경 파일을 확인합니다."
                });

                snapshot.RawLastOutput = RunPrivilegedCommand(client, options, "last -n 100 2>/dev/null", 15);
                snapshot.RawLastbOutput = RunPrivilegedCommand(client, options, "lastb -n 100 2>/dev/null", 15);

                var persistCmd =
                    "echo '@@RHOSTS@@'; ls -la /root/.rhosts /etc/hosts.equiv 2>/dev/null; cat /root/.rhosts /etc/hosts.equiv 2>/dev/null; " +
                    "echo '@@AUTHKEYS@@'; find /root /home -maxdepth 3 -name authorized_keys -ls -exec cat {} \\; 2>/dev/null; " +
                    "echo '@@PRELOAD@@'; ls -la /etc/ld.so.preload 2>/dev/null; cat /etc/ld.so.preload 2>/dev/null; " +
                    "echo '@@CRON@@'; cat /etc/crontab /var/spool/cron/crontabs/* /var/spool/cron/* 2>/dev/null | grep -v '^#' | grep -v '^$'; " +
                    "echo '@@RCLOCAL@@'; cat /etc/rc.local 2>/dev/null | grep -v '^#' | grep -v '^$'; " +
                    "echo '@@ROOTDIR@@'; ls -la / /tmp /var/tmp /dev/shm 2>/dev/null; " +
                    "echo '@@WEBSHELLS@@'; find /var/www /srv/www /usr/share/nginx /var/lib/tomcat* -maxdepth 5 \\( -name '*shell*' -o -name '*cmd*' -o -name '*c99*' -o -name '*r57*' -o -name '*.jsp' -o -name '*.php' \\) -mtime -60 -ls 2>/dev/null | head -n 40";
                snapshot.RawPersistenceOutput = RunPrivilegedCommand(client, options, persistCmd, 25);

                var recentCmd =
                    "find / -xdev \\( -path /proc -o -path /sys -o -path /dev -o -path /var/log -o -path /var/run -o -path /var/lib/mysql -o -path /var/lib/postgresql -o -path /var/lib/php5 -o -path /var/lib/dhcp3 \\) -prune -o \\( -mtime -10 -o -ctime -10 \\) -ls 2>/dev/null | head -n 150";
                snapshot.RawRecentFilesOutput = RunPrivilegedCommand(client, options, recentCmd, 30);

                snapshot.PersistenceChecks = AnalyzePersistence(snapshot);
            }

            ct.ThrowIfCancellationRequested();

            // 3. Discover candidate log files across enabled groups + custom paths
            progress?.Report(new CollectionProgress
            {
                Percent = 42,
                Stage = "리눅스 대표 로그 경로 후보군 탐색 중...",
                Detail = "배포판별 후보 경로 및 glob 패턴에서 실제 존재하는 로그 파일을 식별합니다."
            });

            var enabledGroups = candidateGroups.Where(g => g.IsEnabled).ToList();
            var discoveredEntries = DiscoverCandidateFiles(client, options, enabledGroups, ct);

            // Also include synthetic last/lastb as collectible log items if present
            if (!string.IsNullOrWhiteSpace(snapshot.RawLastOutput))
            {
                snapshot.CollectedFiles.Add(new CollectedLogFile
                {
                    GroupId = "auth",
                    GroupName = "로그인 성공 이력 (last / wtmp)",
                    Category = LogCategory.AuthSecurity,
                    RemotePath = "cmd://last -n 100",
                    Found = true,
                    SizeBytes = Encoding.UTF8.GetByteCount(snapshot.RawLastOutput),
                    LastModifiedUtc = snapshot.ServerUtcTime,
                    LineCount = CountLines(snapshot.RawLastOutput),
                    RawContent = snapshot.RawLastOutput
                });
            }

            if (!string.IsNullOrWhiteSpace(snapshot.RawLastbOutput) && !snapshot.RawLastbOutput.Contains("btmp begins", StringComparison.OrdinalIgnoreCase) || snapshot.RawLastbOutput.Split('\n').Length > 3)
            {
                if (!string.IsNullOrWhiteSpace(snapshot.RawLastbOutput))
                {
                    snapshot.CollectedFiles.Add(new CollectedLogFile
                    {
                        GroupId = "auth",
                        GroupName = "로그인 실패 이력 (lastb / btmp)",
                        Category = LogCategory.AuthSecurity,
                        RemotePath = "cmd://lastb -n 100",
                        Found = true,
                        SizeBytes = Encoding.UTF8.GetByteCount(snapshot.RawLastbOutput),
                        LastModifiedUtc = snapshot.ServerUtcTime,
                        LineCount = CountLines(snapshot.RawLastbOutput),
                        RawContent = snapshot.RawLastbOutput
                    });
                }
            }

            // 4. Download contents of found log files
            var foundFiles = discoveredEntries.Where(f => f.Found).ToList();
            var totalToFetch = Math.Max(foundFiles.Count, 1);

            for (int i = 0; i < foundFiles.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                var file = foundFiles[i];
                var pct = 45 + (int)((i + 1) * 50.0 / totalToFetch);
                progress?.Report(new CollectionProgress
                {
                    Percent = Math.Min(pct, 96),
                    Stage = $"로그 수집 중 ({i + 1}/{foundFiles.Count})",
                    Detail = $"{file.RemotePath} ({file.SizeFormatted})"
                });

                var maxLines = Math.Clamp(options.MaxLinesPerLog, 500, 100000);
                var cmd = $"tail -n {maxLines} '{EscapeSingleQuote(file.RemotePath)}' 2>/dev/null";
                var content = RunPrivilegedCommand(client, options, cmd, 30);
                file.RawContent = content;
                file.LineCount = CountLines(content);
                if (file.SizeBytes > 0 && file.LineCount >= maxLines)
                {
                    file.Note = $"최신 {maxLines:N0}줄 수집됨";
                }
            }

            snapshot.CollectedFiles.AddRange(discoveredEntries);

            client.Disconnect();

            progress?.Report(new CollectionProgress
            {
                Percent = 100,
                Stage = "원격 수집 완료",
                Detail = $"발견된 로그 {foundFiles.Count}개 파일, 총 {foundFiles.Sum(f => f.LineCount):N0}줄 수집 완료"
            });

            return snapshot;
        }, ct);
    }

    private List<CollectedLogFile> DiscoverCandidateFiles(
        SshClient client,
        SshConnectionOptions options,
        List<LogPathCandidateGroup> groups,
        CancellationToken ct)
    {
        var results = new List<CollectedLogFile>();
        var seenPaths = new HashSet<string>(StringComparer.Ordinal);

        // Build one fast discovery command per group to minimize SSH round-trips
        foreach (var group in groups)
        {
            ct.ThrowIfCancellationRequested();
            var candidatePaths = group.CandidatePaths
                .Where(p => options.CollectRotatedLogs || (!p.EndsWith(".1") && !p.EndsWith(".0") && !p.EndsWith("-1")))
                .ToList();

            var sb = new StringBuilder();
            foreach (var path in candidatePaths)
            {
                var esc = EscapeSingleQuote(path);
                sb.Append($"if [ -f '{esc}' ] && [ -s '{esc}' ]; then stat -c 'FOUND|%s|%Y|%n' '{esc}' 2>/dev/null; else echo 'MISS|0|0|{esc}'; fi; ");
            }
            foreach (var glob in group.GlobPatterns)
            {
                // Intentionally unquoted glob for shell expansion
                sb.Append($"for f in {glob}; do if [ -f \"$f\" ] && [ -s \"$f\" ]; then stat -c 'FOUND|%s|%Y|%n' \"$f\" 2>/dev/null; fi; done; ");
            }

            var output = RunPrivilegedCommand(client, options, sb.ToString(), 25);
            foreach (var rawLine in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var line = rawLine.Trim();
                var parts = line.Split('|', 4);
                if (parts.Length < 4) continue;
                var status = parts[0];
                var path = parts[3].Trim();

                if (string.IsNullOrWhiteSpace(path) || path.EndsWith(".gz") || path.EndsWith(".bz2") || path.EndsWith(".xz"))
                    continue;
                if (!seenPaths.Add(path))
                    continue;

                long.TryParse(parts[1], out var sizeBytes);
                DateTime? mtime = null;
                if (long.TryParse(parts[2], out var epoch) && epoch > 0)
                {
                    mtime = DateTimeOffset.FromUnixTimeSeconds(epoch).UtcDateTime;
                }

                // Skip tiny empty samba placeholder files like log.nmbd if huge number of files; keep up to 15 samba files sorted later
                results.Add(new CollectedLogFile
                {
                    GroupId = group.Id,
                    GroupName = group.Name,
                    Category = group.Category,
                    RemotePath = path,
                    Found = status == "FOUND",
                    SizeBytes = sizeBytes,
                    LastModifiedUtc = mtime
                });
            }
        }

        // Custom extra paths entered by user
        if (!string.IsNullOrWhiteSpace(options.CustomExtraPaths))
        {
            var customLines = options.CustomExtraPaths
                .Split(new[] { '\r', '\n', ';', ',' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(s => s.Trim())
                .Where(s => s.StartsWith("/"))
                .Distinct();

            var sb = new StringBuilder();
            foreach (var path in customLines)
            {
                var esc = EscapeSingleQuote(path);
                sb.Append($"if [ -f '{esc}' ]; then stat -c 'FOUND|%s|%Y|%n' '{esc}' 2>/dev/null; else echo 'MISS|0|0|{esc}'; fi; ");
            }

            if (sb.Length > 0)
            {
                var output = RunPrivilegedCommand(client, options, sb.ToString(), 15);
                foreach (var rawLine in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    var parts = rawLine.Trim().Split('|', 4);
                    if (parts.Length < 4) continue;
                    var path = parts[3].Trim();
                    if (!seenPaths.Add(path)) continue;
                    long.TryParse(parts[1], out var sizeBytes);
                    DateTime? mtime = long.TryParse(parts[2], out var ep) && ep > 0
                        ? DateTimeOffset.FromUnixTimeSeconds(ep).UtcDateTime
                        : null;

                    results.Add(new CollectedLogFile
                    {
                        GroupId = "custom",
                        GroupName = "사용자 지정 경로",
                        Category = LogPathCatalog.InferCategoryFromPath(path),
                        RemotePath = path,
                        Found = parts[0] == "FOUND",
                        SizeBytes = sizeBytes,
                        LastModifiedUtc = mtime
                    });
                }
            }
        }

        // Limit samba glob files if there are too many (keep most recently modified 12)
        var sambaFound = results.Where(r => r.Found && r.RemotePath.Contains("/samba/")).OrderByDescending(r => r.LastModifiedUtc).ToList();
        if (sambaFound.Count > 12)
        {
            var toDrop = new HashSet<CollectedLogFile>(sambaFound.Skip(12));
            results.RemoveAll(r => toDrop.Contains(r));
        }

        return results;
    }

    private static SshClient CreateClient(SshConnectionOptions options)
    {
        var authMethods = new List<AuthenticationMethod>();

        if (!string.IsNullOrWhiteSpace(options.PrivateKeyPath) && File.Exists(options.PrivateKeyPath))
        {
            var keyFile = string.IsNullOrEmpty(options.Password)
                ? new PrivateKeyFile(options.PrivateKeyPath)
                : new PrivateKeyFile(options.PrivateKeyPath, options.Password);
            authMethods.Add(new PrivateKeyAuthenticationMethod(options.Username, keyFile));
        }

        if (!string.IsNullOrEmpty(options.Password))
        {
            authMethods.Add(new PasswordAuthenticationMethod(options.Username, options.Password));
            authMethods.Add(new KeyboardInteractiveAuthenticationMethod(options.Username));
            if (authMethods[^1] is KeyboardInteractiveAuthenticationMethod ki)
            {
                ki.AuthenticationPrompt += (_, e) =>
                {
                    foreach (var prompt in e.Prompts)
                        prompt.Response = options.Password;
                };
            }
        }

        var connInfo = new ConnectionInfo(options.Host, options.Port, options.Username, authMethods.ToArray())
        {
            Timeout = TimeSpan.FromSeconds(Math.Clamp(options.TimeoutSeconds, 5, 60))
        };

        return new SshClient(connInfo);
    }

    private static string RunRawCommand(SshClient client, string command, int timeoutSec)
    {
        using var cmd = client.CreateCommand(command);
        cmd.CommandTimeout = TimeSpan.FromSeconds(timeoutSec);
        return cmd.Execute();
    }

    private static string RunPrivilegedCommand(SshClient client, SshConnectionOptions options, string innerCommand, int timeoutSec)
    {
        string fullCommand;
        if (!options.UseSudo || string.Equals(options.Username, "root", StringComparison.OrdinalIgnoreCase))
        {
            fullCommand = $"sh -c '{EscapeSingleQuote(innerCommand)}'";
        }
        else
        {
            var pw = EscapeSingleQuote(options.EffectiveSudoPassword);
            var cmdEsc = EscapeSingleQuote(innerCommand);
            fullCommand = $"printf '%s\\n' '{pw}' | sudo -S -p '' sh -c '{cmdEsc}' 2>/dev/null";
        }

        using var cmd = client.CreateCommand(fullCommand);
        cmd.CommandTimeout = TimeSpan.FromSeconds(timeoutSec);
        return cmd.Execute();
    }

    private static string EscapeSingleQuote(string input) => input.Replace("'", "'\\''");

    private static int CountLines(string text)
    {
        if (string.IsNullOrEmpty(text)) return 0;
        int count = 0;
        foreach (var ch in text)
            if (ch == '\n') count++;
        return text.EndsWith('\n') ? count : count + 1;
    }

    private static void ParseSystemBaseline(SystemInspectionSnapshot snapshot)
    {
        var sections = SplitMarkerSections(snapshot.RawSystemBaseline);

        if (sections.TryGetValue("HOST", out var host))
            snapshot.Hostname = host.Trim();

        if (sections.TryGetValue("UNAME", out var uname))
            snapshot.KernelInfo = uname.Trim();

        if (sections.TryGetValue("OS", out var os))
        {
            var pretty = Regex.Match(os, @"PRETTY_NAME=""?([^""\r\n]+)""?");
            if (pretty.Success)
                snapshot.OsInfo = pretty.Groups[1].Value.Trim();
            else
            {
                var desc = Regex.Match(os, @"DISTRIB_DESCRIPTION=""?([^""\r\n]+)""?");
                snapshot.OsInfo = desc.Success
                    ? desc.Groups[1].Value.Trim()
                    : os.Replace("\r", "").Replace("\n", " ").Trim();
            }
        }

        if (sections.TryGetValue("UPTIME", out var up))
            snapshot.Uptime = up.Trim();

        if (sections.TryGetValue("LOCAL", out var localStr) &&
            DateTime.TryParseExact(localStr.Trim(), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var srvLocal))
        {
            snapshot.ServerLocalTime = srvLocal;
        }

        if (sections.TryGetValue("UTC", out var utcStr) &&
            DateTime.TryParseExact(utcStr.Trim(), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var srvUtc))
        {
            snapshot.ServerUtcTime = srvUtc;
            snapshot.ClockSkew = srvUtc - snapshot.CollectedAtUtc;
        }
        else if (sections.TryGetValue("EPOCH", out var epStr) && long.TryParse(epStr.Trim(), out var ep))
        {
            var dt = DateTimeOffset.FromUnixTimeSeconds(ep).UtcDateTime;
            snapshot.ServerUtcTime = dt;
            snapshot.ClockSkew = dt - snapshot.CollectedAtUtc;
        }

        if (sections.TryGetValue("NET", out var net))
        {
            var ips = Regex.Matches(net, @"(?:inet addr:|inet )(\d{1,3}(?:\.\d{1,3}){3})")
                .Select(m => m.Groups[1].Value)
                .Where(ip => ip != "127.0.0.1")
                .Distinct()
                .ToList();
            snapshot.IpAddresses = ips.Count > 0 ? string.Join(", ", ips) : snapshot.TargetHost;
        }
    }

    public static List<ProcessInfoItem> ParseProcesses(string raw)
    {
        var list = new List<ProcessInfoItem>();
        if (string.IsNullOrWhiteSpace(raw)) return list;

        var lines = raw.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawLine in lines.Skip(1))
        {
            var line = rawLine.TrimEnd('\r');
            var parts = Regex.Split(line.TrimStart(), @"\s+");
            if (parts.Length < 11) continue;
            if (!int.TryParse(parts[1], out var pid)) continue;

            // Find command portion cleanly
            var match = Regex.Match(line.TrimStart(), @"^\S+\s+\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(.+)$");
            var cmd = match.Success ? match.Groups[1].Value : string.Join(" ", parts.Skip(10));

            var item = new ProcessInfoItem
            {
                User = parts[0],
                Pid = pid,
                Cpu = parts[2],
                Mem = parts[3],
                Stat = parts[7],
                StartTime = parts[8],
                Command = cmd
            };

            // Suspicious process heuristics (including Metasploit/Meterpreter/rootkit/reverse shell)
            var reasons = new List<string>();
            var trimmedCmd = cmd.TrimStart(' ', '|', '\\', '_', '-');

            if (Regex.IsMatch(trimmedCmd, @"^\./[A-Za-z0-9]{6,}$") || Regex.IsMatch(trimmedCmd, @"^/[A-Za-z0-9]{6,}(\s|$)"))
            {
                if (!trimmedCmd.StartsWith("/sbin/") && !trimmedCmd.StartsWith("/usr/") && !trimmedCmd.StartsWith("/bin/") &&
                    !trimmedCmd.StartsWith("/lib/") && !trimmedCmd.StartsWith("/etc/") && !trimmedCmd.StartsWith("/opt/"))
                    reasons.Add("루트(/) 경로에서 실행된 정체불명/랜덤명 바이너리 (악성코드·백도어 의심)");
            }

            if (Regex.IsMatch(cmd, @"(^|\s)(/tmp/|/var/tmp/|/dev/shm/)[^\s]+", RegexOptions.IgnoreCase))
                reasons.Add("임시 디렉터리(/tmp, /dev/shm)에서 실행된 프로세스");

            if (Regex.IsMatch(cmd, @"(nc\s+.*-e|ncat.*-e|/dev/tcp/|bash\s+-i|sh\s+-i|python.*socket|perl.*socket|meterpreter|mettle|xmrig|minerd)", RegexOptions.IgnoreCase))
                reasons.Add("리버스 셸 / 백도어 / 크립토마이너 패턴 탐지");

            if (item.User == "root" && item.Stat.Contains('N') && reasons.Count > 0)
                reasons.Add("root 권한 + Nice 상속(SNl) — 취약 서비스(vsftpd/xinetd 등)에서 파생된 백도어 가능성");

            if (reasons.Count > 0)
            {
                item.IsSuspicious = true;
                item.SuspiciousReason = string.Join("; ", reasons);
            }

            list.Add(item);
        }

        return list.OrderByDescending(p => p.IsSuspicious).ThenBy(p => p.Pid).ToList();
    }

    public static List<SocketInfoItem> ParseSockets(string raw)
    {
        var list = new List<SocketInfoItem>();
        if (string.IsNullOrWhiteSpace(raw)) return list;

        var suspiciousPorts = new Dictionary<int, string>
        {
            [6200] = "vsftpd 2.3.4 백도어 셸 포트 (TCP 6200)",
            [4444] = "Metasploit 기본 C2 리버스 셸 포트 (TCP 4444)",
            [1524] = "Ingreslock 루트 백도어 셸 포트 (TCP 1524)",
            [31337] = "알려진 백도어 포트 (31337)",
            [6667] = "UnrealIRCd 서비스/백도어 위험 포트 (TCP 6667)",
            [3632] = "DistCC 취약 원격실행 서비스 포트 (TCP 3632)",
            [5900] = "VNC 원격 GUI 포트 (TCP 5900)",
            [512] = "rexec 취약 원격실행 포트 (TCP 512)",
            [513] = "rlogin 무인증 위험 포트 (TCP 513)",
            [514] = "rsh 무인증 위험 포트 (TCP 514)",
            [1099] = "Java RMI 취약 역직렬화 포트 (TCP 1099)"
        };

        foreach (var rawLine in raw.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (!line.StartsWith("tcp", StringComparison.OrdinalIgnoreCase) &&
                !line.StartsWith("udp", StringComparison.OrdinalIgnoreCase))
                continue;

            var parts = Regex.Split(line, @"\s+");
            if (parts.Length < 5) continue;

            SocketInfoItem item;
            if (parts[0].StartsWith("tcp") || parts[0].StartsWith("udp"))
            {
                // netstat -antup format: Proto Recv-Q Send-Q Local Foreign State PID/Program
                // ss -antup format: Netid State Recv-Q Send-Q Local Peer Process
                if (int.TryParse(parts[1], out _))
                {
                    item = new SocketInfoItem
                    {
                        Protocol = parts[0],
                        LocalAddress = parts.Length > 3 ? parts[3] : "",
                        ForeignAddress = parts.Length > 4 ? parts[4] : "",
                        State = parts.Length > 5 && !parts[5].Contains('/') && parts[5] != "-" ? parts[5] : "",
                        PidProgram = parts.Length > 6 ? string.Join(" ", parts.Skip(6)) : (parts.Length > 5 ? parts[5] : "")
                    };
                }
                else
                {
                    item = new SocketInfoItem
                    {
                        Protocol = parts[0],
                        State = parts[1],
                        LocalAddress = parts.Length > 4 ? parts[4] : "",
                        ForeignAddress = parts.Length > 5 ? parts[5] : "",
                        PidProgram = parts.Length > 6 ? string.Join(" ", parts.Skip(6)) : ""
                    };
                }
            }
            else continue;

            var reasons = new List<string>();
            var localPortMatch = RegexPortExtract.Match(item.LocalAddress);
            var foreignPortMatch = RegexPortExtract.Match(item.ForeignAddress);

            if (localPortMatch.Success && int.TryParse(localPortMatch.Groups[1].Value, out var lport) &&
                suspiciousPorts.TryGetValue(lport, out var lreason))
            {
                reasons.Add(lreason);
            }

            if (foreignPortMatch.Success && int.TryParse(foreignPortMatch.Groups[1].Value, out var fport) &&
                suspiciousPorts.TryGetValue(fport, out var freason))
            {
                reasons.Add($"외부 {freason}");
            }

            if (Regex.IsMatch(item.PidProgram, @"/[A-Za-z0-9]{6,}$") &&
                !Regex.IsMatch(item.PidProgram, @"/(sshd|apache2|nginx|mysqld|postgres|vsftpd|proftpd|smbd|nmbd|named|master|xinetd|inetd|distccd|java|rmiregistry|ruby|unreal|Xtightvnc|rpc\.|portmap|dhclient|ntpd|cupsd|systemd)", RegexOptions.IgnoreCase))
            {
                reasons.Add($"비정상 프로세스명({item.PidProgram})의 네트워크 소켓 점유");
            }

            if (reasons.Count > 0)
            {
                item.IsSuspicious = true;
                item.SuspiciousReason = string.Join("; ", reasons);
            }

            list.Add(item);
        }

        return list.OrderByDescending(s => s.IsSuspicious).ThenBy(s => s.LocalAddress).ToList();
    }

    public static List<PersistenceCheckItem> AnalyzePersistence(SystemInspectionSnapshot snapshot)
    {
        var items = new List<PersistenceCheckItem>();
        var sections = SplitMarkerSections(snapshot.RawPersistenceOutput);

        if (sections.TryGetValue("RHOSTS", out var rhosts))
        {
            if (rhosts.Contains("+ +") || Regex.IsMatch(rhosts, @"^\s*\+\s*$", RegexOptions.Multiline))
            {
                items.Add(new PersistenceCheckItem
                {
                    CheckName = ".rhosts / hosts.equiv 신뢰 설정",
                    TargetPath = "/root/.rhosts",
                    Severity = ThreatSeverity.Critical,
                    Status = "위험 설정 발견 (+ +)",
                    Detail = "모든 호스트/사용자의 무인증 rsh/rlogin root 로그인을 허용하는 '+ +' 설정이 존재합니다."
                });
            }
            else
            {
                items.Add(new PersistenceCheckItem
                {
                    CheckName = ".rhosts / hosts.equiv 신뢰 설정",
                    TargetPath = "/root/.rhosts",
                    Severity = ThreatSeverity.Info,
                    Status = "이상 없음",
                    Detail = "무인증 허용 설정 미발견"
                });
            }
        }

        if (sections.TryGetValue("PRELOAD", out var preload))
        {
            if (!string.IsNullOrWhiteSpace(preload))
            {
                items.Add(new PersistenceCheckItem
                {
                    CheckName = "LD_PRELOAD 루트킷 점검",
                    TargetPath = "/etc/ld.so.preload",
                    Severity = ThreatSeverity.Critical,
                    Status = "파일 존재 (주의)",
                    Detail = preload.Trim()
                });
            }
            else
            {
                items.Add(new PersistenceCheckItem
                {
                    CheckName = "LD_PRELOAD 루트킷 점검",
                    TargetPath = "/etc/ld.so.preload",
                    Severity = ThreatSeverity.Info,
                    Status = "이상 없음",
                    Detail = "/etc/ld.so.preload 파일 없음"
                });
            }
        }

        if (sections.TryGetValue("AUTHKEYS", out var authKeys))
        {
            var keyCount = authKeys.Split('\n').Count(l => l.Contains("ssh-rsa") || l.Contains("ssh-ed25519") || l.Contains("ecdsa-"));
            items.Add(new PersistenceCheckItem
            {
                CheckName = "SSH authorized_keys 점검",
                TargetPath = "/root/.ssh, /home/*/.ssh",
                Severity = keyCount > 0 ? ThreatSeverity.Medium : ThreatSeverity.Info,
                Status = keyCount > 0 ? $"등록 키 {keyCount}건 확인 필요" : "등록된 공개키 없음",
                Detail = keyCount > 0 ? authKeys.Trim().Substring(0, Math.Min(300, authKeys.Trim().Length)) : "비인가 SSH 공개키 미발견"
            });
        }

        if (sections.TryGetValue("ROOTDIR", out var rootDir))
        {
            // Check suspicious random files directly in /
            var suspiciousRootFiles = new List<string>();
            foreach (var line in rootDir.Split('\n'))
            {
                if (Regex.IsMatch(line, @"^-rwx.*\s+([A-Za-z0-9]{6,16})\s*$"))
                {
                    var name = Regex.Match(line, @"\s+([A-Za-z0-9]{6,16})\s*$").Groups[1].Value;
                    if (!new[] { "vmlinuz", "initrd", "nohup" }.Any(k => name.StartsWith(k, StringComparison.OrdinalIgnoreCase)))
                        suspiciousRootFiles.Add("/" + name);
                }
            }

            if (suspiciousRootFiles.Count > 0)
            {
                items.Add(new PersistenceCheckItem
                {
                    CheckName = "루트(/) · 임시 디렉터리 실행 바이너리",
                    TargetPath = string.Join(", ", suspiciousRootFiles),
                    Severity = ThreatSeverity.Critical,
                    Status = $"의심 실행파일 {suspiciousRootFiles.Count}건",
                    Detail = $"루트 디렉터리 등에 정체불명의 실행 권한 바이너리({string.Join(", ", suspiciousRootFiles)})가 존재합니다. 악성코드 드롭 흔적으로 정밀 분석이 필요합니다."
                });
            }
        }

        if (sections.TryGetValue("WEBSHELLS", out var webshells) && !string.IsNullOrWhiteSpace(webshells))
        {
            var shellLines = webshells.Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Where(l => Regex.IsMatch(l, @"(shell|cmd|c99|r57|backdoor|uploads/.*\.php)", RegexOptions.IgnoreCase))
                .ToList();
            if (shellLines.Count > 0)
            {
                items.Add(new PersistenceCheckItem
                {
                    CheckName = "웹 루트 내 웹셸 의심 파일",
                    TargetPath = "/var/www 외 웹 디렉터리",
                    Severity = ThreatSeverity.High,
                    Status = $"의심 파일 {shellLines.Count}건",
                    Detail = string.Join(Environment.NewLine, shellLines.Take(8))
                });
            }
        }

        if (sections.TryGetValue("CRON", out var cron))
        {
            var suspiciousCron = cron.Split('\n')
                .Where(l => Regex.IsMatch(l, @"(curl|wget|nc\s|/dev/tcp|base64|python|perl|bash\s+-i|/tmp/)", RegexOptions.IgnoreCase))
                .ToList();
            items.Add(new PersistenceCheckItem
            {
                CheckName = "Crontab 예약 작업 지속성",
                TargetPath = "/etc/crontab, /var/spool/cron/*",
                Severity = suspiciousCron.Count > 0 ? ThreatSeverity.High : ThreatSeverity.Info,
                Status = suspiciousCron.Count > 0 ? $"의심 항목 {suspiciousCron.Count}건" : "이상 없음",
                Detail = suspiciousCron.Count > 0 ? string.Join("; ", suspiciousCron) : "악성 예약 작업 미발견"
            });
        }

        return items;
    }

    private static Dictionary<string, string> SplitMarkerSections(string raw)
    {
        var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(raw)) return dict;

        string? currentKey = null;
        var sb = new StringBuilder();
        foreach (var line in raw.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith("@@") && trimmed.EndsWith("@@") && trimmed.Length > 4)
            {
                if (currentKey != null)
                    dict[currentKey] = sb.ToString();
                currentKey = trimmed[2..^2];
                sb.Clear();
            }
            else if (currentKey != null)
            {
                sb.AppendLine(line.TrimEnd('\r'));
            }
        }

        if (currentKey != null)
            dict[currentKey] = sb.ToString();

        return dict;
    }
}
