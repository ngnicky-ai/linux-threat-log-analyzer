using LinuxThreatAnalyzer.Models;

namespace LinuxThreatAnalyzer.Services;

public static class LogPathCatalog
{
    public static List<LogPathCandidateGroup> CreateDefaultGroups()
    {
        return new List<LogPathCandidateGroup>
        {
            new()
            {
                Id = "web",
                Name = "웹 서버 로그 (Apache / Nginx / Tomcat)",
                Category = LogCategory.WebApacheNginx,
                Description = "접속 URL, HTTP 상태코드, User-Agent, 웹 공격(RCE/SQLi/XSS/스캐너/LFI) 분석",
                IsEnabled = true,
                CandidatePaths = new()
                {
                    "/var/log/apache2/access.log",
                    "/var/log/apache2/access.log.1",
                    "/var/log/apache2/error.log",
                    "/var/log/apache2/error.log.1",
                    "/var/log/httpd/access_log",
                    "/var/log/httpd/access_log-1",
                    "/var/log/httpd/error_log",
                    "/var/log/httpd/ssl_access_log",
                    "/var/log/nginx/access.log",
                    "/var/log/nginx/access.log.1",
                    "/var/log/nginx/error.log"
                },
                GlobPatterns = new()
                {
                    "/var/log/tomcat*/catalina*.out",
                    "/var/log/tomcat*/localhost_access_log*"
                }
            },
            new()
            {
                Id = "auth",
                Name = "인증 · 보안 로그 (auth.log / secure / audit)",
                Category = LogCategory.AuthSecurity,
                Description = "SSH 무차별 대입, rsh/rlogin 무인증 root 로그인, sudo 권한 상승, 계정 변경 탐지",
                IsEnabled = true,
                CandidatePaths = new()
                {
                    "/var/log/auth.log",
                    "/var/log/auth.log.1",
                    "/var/log/auth.log.0",
                    "/var/log/secure",
                    "/var/log/secure-1",
                    "/var/log/audit/audit.log"
                }
            },
            new()
            {
                Id = "sysdaemon",
                Name = "시스템 · 데몬 · 커널 · 메일 로그",
                Category = LogCategory.SystemDaemon,
                Description = "DistCC RCE, TFTP/Telnet/AJP/NFS 공격, 서비스 이상 징후 및 시스템 이벤트 분석",
                IsEnabled = true,
                CandidatePaths = new()
                {
                    "/var/log/daemon.log",
                    "/var/log/daemon.log.0",
                    "/var/log/daemon.log.1",
                    "/var/log/syslog",
                    "/var/log/syslog.0",
                    "/var/log/syslog.1",
                    "/var/log/messages",
                    "/var/log/kern.log",
                    "/var/log/mail.log",
                    "/var/log/maillog"
                }
            },
            new()
            {
                Id = "ftp",
                Name = "FTP 서비스 로그 (vsftpd / ProFTPD)",
                Category = LogCategory.FtpService,
                Description = "vsftpd 2.3.4 백도어 트리거, 익명 FTP 로그인, ProFTPD Log4Shell/취약점 프로브 탐지",
                IsEnabled = true,
                CandidatePaths = new()
                {
                    "/var/log/vsftpd.log",
                    "/var/log/vsftpd.log.1",
                    "/var/log/xferlog",
                    "/var/log/proftpd/proftpd.log",
                    "/var/log/proftpd/proftpd.log.1"
                }
            },
            new()
            {
                Id = "vnc_irc",
                Name = "원격 GUI · IRC 로그 (VNC / UnrealIRCd)",
                Category = LogCategory.RemoteVncIrc,
                Description = "VNC Root GUI 인증 통과·조작 흔적 및 UnrealIRCd 3.2.8.1 백도어 접속 탐지",
                IsEnabled = true,
                CandidatePaths = new()
                {
                    "/etc/unreal/ircd.log",
                    "/var/log/unrealircd.log",
                    "/var/log/ircd.log"
                },
                GlobPatterns = new()
                {
                    "/root/.vnc/*.log",
                    "/home/*/.vnc/*.log"
                }
            },
            new()
            {
                Id = "samba_db",
                Name = "Samba · 데이터베이스 로그 (SMB / PG / MySQL)",
                Category = LogCategory.SambaDatabase,
                Description = "Samba 공격자 호스트 접근·Log4Shell 프로브, PostgreSQL/MySQL 인증 실패 및 스캔 탐지",
                IsEnabled = true,
                CandidatePaths = new()
                {
                    "/var/log/mysql/error.log",
                    "/var/log/mysqld.log",
                    "/var/log/mariadb/mariadb.log"
                },
                GlobPatterns = new()
                {
                    "/var/log/samba/log.*",
                    "/var/log/postgresql/postgresql*.log",
                    "/var/log/postgresql/postgresql*.log.1"
                }
            }
        };
    }

    public static LogCategory InferCategoryFromPath(string path)
    {
        var lower = path.ToLowerInvariant().Replace('\\', '/');
        if (lower.Contains("apache") || lower.Contains("httpd") || lower.Contains("nginx") ||
            lower.Contains("access.log") || lower.Contains("access_log") || lower.Contains("error.log") ||
            lower.Contains("tomcat") || lower.Contains("catalina"))
            return LogCategory.WebApacheNginx;

        if (lower.Contains("auth.log") || lower.Contains("secure") || lower.Contains("audit.log") ||
            lower.Contains("last") || lower.Contains("wtmp") || lower.Contains("btmp"))
            return LogCategory.AuthSecurity;

        if (lower.Contains("vsftpd") || lower.Contains("proftpd") || lower.Contains("xferlog"))
            return LogCategory.FtpService;

        if (lower.Contains(".vnc") || lower.Contains("vnc") || lower.Contains("ircd") || lower.Contains("unreal"))
            return LogCategory.RemoteVncIrc;

        if (lower.Contains("samba") || lower.Contains("postgres") || lower.Contains("mysql") || lower.Contains("mariadb"))
            return LogCategory.SambaDatabase;

        return LogCategory.SystemDaemon;
    }
}
