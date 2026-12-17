using System.IO;
using System.Net;
using System.Text;
using LinuxThreatAnalyzer.Models;

namespace LinuxThreatAnalyzer.Services;

public static class ReportExporter
{
    public static void ExportHtmlReport(string filePath, SystemInspectionSnapshot? snapshot, AnalysisResult result, FilterCriteria filter)
    {
        var sb = new StringBuilder();
        var host = WebUtility.HtmlEncode(snapshot?.TargetHost ?? "로컬 로그");
        var hostname = WebUtility.HtmlEncode(snapshot?.Hostname ?? "-");
        var os = WebUtility.HtmlEncode(snapshot?.OsInfo ?? "-");
        var sevClass = result.HighestSeverity switch
        {
            ThreatSeverity.Critical => "crit",
            ThreatSeverity.High => "high",
            ThreatSeverity.Medium => "med",
            _ => "ok"
        };

        sb.AppendLine("<!DOCTYPE html><html lang='ko'><head><meta charset='UTF-8'>");
        sb.AppendLine($"<title>리눅스 침해 종합 위협 분석 보고서 - {host}</title>");
        sb.AppendLine(@"<style>
body{margin:0;font-family:'Malgun Gothic','Segoe UI',sans-serif;background:#f1f5f9;color:#0f172a;line-height:1.6;font-size:14px}
.wrap{max-width:1240px;margin:24px auto;padding:0 20px 60px}
.hero{background:linear-gradient(135deg,#0f172a,#1e293b 65%,#1e3a8a);color:#fff;padding:24px 28px;border-radius:14px;margin-bottom:20px}
.hero h1{margin:0 0 6px;font-size:22px}.hero p{margin:0;color:#cbd5e1;font-size:13px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-bottom:20px}
.kpi{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px 18px}
.kpi .lbl{font-size:12px;color:#64748b;font-weight:700}.kpi .val{font-size:24px;font-weight:800;margin:4px 0}
.kpi .sub{font-size:12px;color:#64748b}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:20px 22px;margin-bottom:18px}
.card h2{margin:0 0 14px;font-size:17px;border-bottom:2px solid #f1f5f9;padding-bottom:8px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#f8fafc;text-align:left;padding:9px 10px;border-bottom:2px solid #e2e8f0;color:#334155}
td{padding:8px 10px;border-bottom:1px solid #f1f5f9;vertical-align:top}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;color:#fff}
.b-Critical{background:#dc2626}.b-High{background:#ea580c}.b-Medium{background:#d97706}.b-Low{background:#2563eb}.b-Info{background:#64748b}
.threat-box{border:1px solid #e2e8f0;border-left:4px solid #dc2626;border-radius:8px;padding:14px 16px;margin-bottom:14px;background:#fff}
.threat-box.High{border-left-color:#ea580c}.threat-box.Medium{border-left-color:#d97706}.threat-box.Low{border-left-color:#2563eb}
.meta{display:grid;grid-template-columns:130px 1fr;gap:4px 12px;font-size:12.8px;margin:8px 0;background:#f8fafc;padding:10px 12px;border-radius:8px}
.meta b{color:#475569}
pre{background:#0f172a;color:#e2e8f0;padding:10px 12px;border-radius:8px;overflow-x:auto;font-size:11.8px;font-family:Consolas,monospace;margin:8px 0 0}
.interp{background:#fef2f2;border-radius:8px;padding:10px 12px;margin-top:8px;font-size:13px}
.rec{background:#eff6ff;border-radius:8px;padding:10px 12px;margin-top:6px;font-size:13px}
</style></head><body><div class='wrap'>");

        sb.AppendLine($"<div class='hero'><h1>리눅스 침해 종합 위협 로그 분석 보고서 — {host} ({hostname})</h1>");
        sb.AppendLine($"<p>OS: {os} · 보고서 생성: {DateTime.Now:yyyy-MM-dd HH:mm:ss} · 분석 로그: {result.FilteredLogsCount:N0}건 · 필터 기간: {(result.FilterStartTime.HasValue ? $"{result.FilterStartTime:yyyy-MM-dd HH:mm} ~ {result.FilterEndTime:yyyy-MM-dd HH:mm}" : "전체 기간")}</p>");
        if (snapshot?.HasSignificantClockSkew == true)
            sb.AppendLine($"<p style='color:#fde68a;margin-top:4px'>⚠ 서버 시계 오차 감지: {WebUtility.HtmlEncode(snapshot.ClockSkewDescription)}</p>");
        sb.AppendLine("</div>");

        sb.AppendLine("<div class='kpis'>");
        sb.AppendLine($"<div class='kpi'><div class='lbl'>전체 분석 로그</div><div class='val'>{result.FilteredLogsCount:N0}건</div><div class='sub'>웹 로그 {result.WebLogsCount:N0}건 · 원본 {result.TotalRawLogs:N0}건</div></div>");
        sb.AppendLine($"<div class='kpi'><div class='lbl'>탐지된 보안 위협 그룹</div><div class='val' style='color:#dc2626'>{result.ThreatGroups.Count:N0}건</div><div class='sub'>심각 {result.CriticalGroupCount} · 높음 {result.HighGroupCount} · 보통 {result.MediumGroupCount} · 낮음 {result.LowGroupCount}</div></div>");
        sb.AppendLine($"<div class='kpi'><div class='lbl'>고유 접속 IP</div><div class='val'>{result.UniqueIpCount:N0}개</div><div class='sub'>고유 웹 URL {result.UniqueUrlCount:N0}개</div></div>");
        sb.AppendLine($"<div class='kpi'><div class='lbl'>웹 오류 응답률 (4xx/5xx)</div><div class='val' style='color:#d97706'>{result.WebErrorRate:F1}%</div><div class='sub'>4xx {result.Web4xxCount:N0}건 · 5xx {result.Web5xxCount:N0}건</div></div>");
        sb.AppendLine($"<div class='kpi'><div class='lbl'>위협 연관 로그</div><div class='val'>{result.ThreatRelatedLogsCount:N0}건</div><div class='sub'>{(result.EarliestLogTime.HasValue ? $"{result.EarliestLogTime:yyyy-MM-dd HH:mm} ~ {result.LatestLogTime:yyyy-MM-dd HH:mm}" : "-")}</div></div>");
        sb.AppendLine("</div>");

        // Threat Details & Interpretations
        sb.AppendLine("<div class='card'><h2>1. 주요 보안 위협 탐지 및 상세 해석</h2>");
        foreach (var g in result.ThreatGroups)
        {
            sb.AppendLine($"<div class='threat-box {g.Severity}'>");
            sb.AppendLine($"<div><span class='badge b-{g.Severity}'>{g.SeverityDisplay}</span> <strong>#{g.Rank} {WebUtility.HtmlEncode(g.Title)}</strong> <span style='color:#64748b;font-size:12px'>({WebUtility.HtmlEncode(g.Category)} · {WebUtility.HtmlEncode(g.TimeRangeText)})</span></div>");
            sb.AppendLine("<div class='meta'>");
            sb.AppendLine($"<b>공격자 IP</b><span>{WebUtility.HtmlEncode(g.AttackerIp)}</span>");
            sb.AppendLine($"<b>대상 서비스/경로</b><span>{WebUtility.HtmlEncode(g.TargetPathOrService)}</span>");
            sb.AppendLine($"<b>로그 출처</b><span>{WebUtility.HtmlEncode(g.LogSourcesSummary)}</span>");
            sb.AppendLine($"<b>MITRE ATT&amp;CK</b><span>{WebUtility.HtmlEncode(g.MitreAttack)}</span>");
            sb.AppendLine($"<b>상태 / 요약</b><span>{WebUtility.HtmlEncode(g.StatusOrStateSummary)}</span>");
            sb.AppendLine($"<b>탐지 건수</b><span style='color:#dc2626;font-weight:700'>{g.Count:N0}건</span>");
            sb.AppendLine("</div>");
            sb.AppendLine($"<div class='interp'><strong>[보안 위협 해석]</strong> {WebUtility.HtmlEncode(g.Interpretation)}</div>");
            sb.AppendLine($"<div class='rec'><strong>[대응 권고]</strong> {WebUtility.HtmlEncode(g.Recommendation)}</div>");
            if (!string.IsNullOrWhiteSpace(g.EvidencePreview))
                sb.AppendLine($"<pre>{WebUtility.HtmlEncode(g.EvidencePreview)}</pre>");
            sb.AppendLine("</div>");
        }
        sb.AppendLine("</div>");

        // IP Analysis Table
        sb.AppendLine("<div class='card'><h2>2. IP별 종합 분석 (상위 30개)</h2><table><thead><tr><th>IP 주소</th><th>최고 심각도</th><th>총 이벤트</th><th>웹 요청</th><th>웹 오류율</th><th>위협 건수</th><th>접근 서비스</th><th>주요 공격 유형</th></tr></thead><tbody>");
        foreach (var ip in result.IpAnalyses.Take(30))
        {
            sb.AppendLine($"<tr><td><code>{WebUtility.HtmlEncode(ip.IpAddress)}</code></td><td><span class='badge b-{ip.MaxSeverity}'>{ip.MaxSeverityDisplay}</span></td><td>{ip.TotalEvents:N0}</td><td>{ip.WebRequests:N0}</td><td>{ip.ErrorRateText}</td><td>{ip.ThreatHits:N0}</td><td>{WebUtility.HtmlEncode(ip.ServicesSummary)}</td><td>{WebUtility.HtmlEncode(ip.TopAttackTypes)}</td></tr>");
        }
        sb.AppendLine("</tbody></table></div>");

        // Status Codes & Top URLs
        if (result.StatusCodes.Count > 0)
        {
            sb.AppendLine("<div class='card'><h2>3. 웹 HTTP 상태 코드 분포</h2><table><thead><tr><th>상태 코드</th><th>설명</th><th>건수</th><th>비율</th><th>고유 IP</th><th>대표 경로</th></tr></thead><tbody>");
            foreach (var sc in result.StatusCodes)
            {
                sb.AppendLine($"<tr><td><strong>{sc.StatusCode}</strong></td><td>{WebUtility.HtmlEncode(sc.Description)}</td><td>{sc.Count:N0}</td><td>{sc.PercentageText}</td><td>{sc.UniqueIpCount}</td><td><code>{WebUtility.HtmlEncode(sc.SampleUrl)}</code></td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        if (result.UrlAnalyses.Count > 0)
        {
            sb.AppendLine("<div class='card'><h2>4. 주요 접속 URL 분석 (상위 40개)</h2><table><thead><tr><th>URL 경로</th><th>심각도</th><th>요청 수</th><th>고유 IP</th><th>메서드</th><th>상태 코드</th><th>탐지 태그</th></tr></thead><tbody>");
            foreach (var u in result.UrlAnalyses.Take(40))
            {
                sb.AppendLine($"<tr><td style='word-break:break-all'><code>{WebUtility.HtmlEncode(u.Url)}</code></td><td><span class='badge b-{u.MaxSeverity}'>{u.MaxSeverityDisplay}</span></td><td>{u.RequestCount:N0}</td><td>{u.UniqueIpCount}</td><td>{WebUtility.HtmlEncode(u.Methods)}</td><td>{WebUtility.HtmlEncode(u.StatusCodesSummary)}</td><td>{WebUtility.HtmlEncode(u.ThreatTagsSummary)}</td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
        }

        sb.AppendLine("</div></body></html>");
        File.WriteAllText(filePath, sb.ToString(), new UTF8Encoding(true));
    }

    public static void ExportThreatsCsv(string filePath, AnalysisResult result)
    {
        var sb = new StringBuilder();
        sb.AppendLine("순위,심각도,분류,위협제목,공격자IP,대상경로/서비스,로그출처,MITRE,상태요약,건수,최초시각,최종시각,위협해석,대응권고");
        foreach (var g in result.ThreatGroups)
        {
            sb.AppendLine(string.Join(",",
                g.Rank,
                Csv(g.SeverityDisplay),
                Csv(g.Category),
                Csv(g.Title),
                Csv(g.AttackerIp),
                Csv(g.TargetPathOrService),
                Csv(g.LogSourcesSummary),
                Csv(g.MitreAttack),
                Csv(g.StatusOrStateSummary),
                g.Count,
                Csv(g.FirstSeen?.ToString("yyyy-MM-dd HH:mm:ss") ?? ""),
                Csv(g.LastSeen?.ToString("yyyy-MM-dd HH:mm:ss") ?? ""),
                Csv(g.Interpretation),
                Csv(g.Recommendation)));
        }
        File.WriteAllText(filePath, sb.ToString(), new UTF8Encoding(true));
    }

    private static string Csv(string? val)
    {
        if (string.IsNullOrEmpty(val)) return "\"\"";
        return "\"" + val.Replace("\"", "\"\"").Replace("\r", " ").Replace("\n", " ") + "\"";
    }
}
