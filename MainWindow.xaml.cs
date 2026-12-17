using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using LinuxThreatAnalyzer.Models;
using LinuxThreatAnalyzer.Services;
using LinuxThreatAnalyzer.Views;
using Microsoft.Win32;

namespace LinuxThreatAnalyzer;

public partial class MainWindow : Window
{
    private readonly LogParserEngine _parser = new();
    private readonly AnalysisService _analyzer = new();

    private SshConnectionOptions _lastSshOptions = new();
    private SystemInspectionSnapshot? _currentSnapshot;
    private List<LogEntry> _allParsedLogs = new();
    private AnalysisResult? _currentResult;
    private bool _suppressFilterEvents = true;
    private double _zoomScale = 1.0;

    public MainWindow()
    {
        InitializeComponent();
        _suppressFilterEvents = false;
        UpdateEmptyStates();
    }

    private void BtnSshCollect_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new SshConnectDialog(_lastSshOptions) { Owner = this };
        if (dlg.ShowDialog() == true && dlg.CollectedSnapshot != null)
        {
            _lastSshOptions = dlg.LastOptions;
            LoadSnapshotIntoWorkspace(dlg.CollectedSnapshot);
        }
    }

    private void BtnOpenLocal_Click(object sender, RoutedEventArgs e)
    {
        var choice = MessageBox.Show(
            this,
            "저장된 스냅샷 폴더(snapshot.json 포함 또는 로그 디렉터리)를 열려면 [예]를,\n개별 로그 파일(access.log, auth.log 등)을 선택하려면 [아니오]를 클릭하세요.",
            "로컬 스냅샷 / 로그 열기",
            MessageBoxButton.YesNoCancel,
            MessageBoxImage.Question);

        if (choice == MessageBoxResult.Cancel) return;

        try
        {
            if (choice == MessageBoxResult.Yes)
            {
                var folderDlg = new OpenFolderDialog
                {
                    Title = "리눅스 로그 스냅샷 또는 로그 디렉터리 선택"
                };
                if (folderDlg.ShowDialog(this) == true)
                {
                    var snap = SnapshotStorageService.LoadFromDirectory(folderDlg.FolderName);
                    LoadSnapshotIntoWorkspace(snap);
                }
            }
            else
            {
                var fileDlg = new OpenFileDialog
                {
                    Title = "리눅스 / Apache 로그 파일 선택",
                    Multiselect = true,
                    Filter = "로그 파일 (*.log;*.log.*;*.txt;*.*)|*.*"
                };
                if (fileDlg.ShowDialog(this) == true && fileDlg.FileNames.Length > 0)
                {
                    var snap = SnapshotStorageService.LoadFromLocalFiles(fileDlg.FileNames, Path.GetFileName(fileDlg.FileNames[0]));
                    LoadSnapshotIntoWorkspace(snap);
                }
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"로컬 로그를 불러오는 중 오류가 발생했습니다:\n{ex.Message}", "불러오기 오류", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void LoadSnapshotIntoWorkspace(SystemInspectionSnapshot snapshot)
    {
        _currentSnapshot = snapshot;
        _allParsedLogs = _parser.ParseSnapshot(snapshot);

        // Initialize DatePicker defaults from data bounds
        _suppressFilterEvents = true;
        var timed = _allParsedLogs.Where(l => l.Timestamp.HasValue).Select(l => l.Timestamp!.Value).ToList();
        if (timed.Count > 0)
        {
            DpStart.SelectedDate = timed.Min().Date;
            DpEnd.SelectedDate = timed.Max().Date;
        }
        RbAll.IsChecked = true;
        SetAllWeekdays(true);
        CmbCategory.SelectedIndex = 0;
        _suppressFilterEvents = false;

        PopulateSystemInspectionTab(snapshot);
        RunAnalysisAndBind();
    }

    private FilterCriteria BuildFilterCriteria()
    {
        var criteria = new FilterCriteria
        {
            ReferenceMode = CmbTimeRef.SelectedIndex switch
            {
                1 => TimeReferenceMode.LatestLogTime,
                2 => TimeReferenceMode.LocalTime,
                _ => TimeReferenceMode.ServerTime
            },
            RangePreset =
                Rb1d.IsChecked == true ? TimeRangePreset.Last1Day :
                Rb3d.IsChecked == true ? TimeRangePreset.Last3Days :
                Rb5d.IsChecked == true ? TimeRangePreset.Last5Days :
                Rb7d.IsChecked == true ? TimeRangePreset.Last7Days :
                Rb10d.IsChecked == true ? TimeRangePreset.Last10Days :
                Rb30d.IsChecked == true ? TimeRangePreset.Last30Days :
                RbExactDays.IsChecked == true ? TimeRangePreset.ExactDaysAgo :
                RbCustomRange.IsChecked == true ? TimeRangePreset.CustomRange :
                TimeRangePreset.All,
            ExactDaysAgo = int.TryParse(TxtExactDays.Text.Trim(), out var d) ? Math.Max(0, d) : 5,
            CustomStartDate = DpStart.SelectedDate,
            CustomEndDate = DpEnd.SelectedDate,
            ExcludeAnalystIp = ChkExcludeIp.IsChecked == true,
            AnalystIp = TxtExcludeIp.Text ?? "",
            SearchKeyword = TxtGlobalSearch.Text ?? ""
        };

        criteria.SelectedDaysOfWeek.Clear();
        if (TglMon.IsChecked == true) criteria.SelectedDaysOfWeek.Add(DayOfWeek.Monday);
        if (TglTue.IsChecked == true) criteria.SelectedDaysOfWeek.Add(DayOfWeek.Tuesday);
        if (TglWed.IsChecked == true) criteria.SelectedDaysOfWeek.Add(DayOfWeek.Wednesday);
        if (TglThu.IsChecked == true) criteria.SelectedDaysOfWeek.Add(DayOfWeek.Thursday);
        if (TglFri.IsChecked == true) criteria.SelectedDaysOfWeek.Add(DayOfWeek.Friday);
        if (TglSat.IsChecked == true) criteria.SelectedDaysOfWeek.Add(DayOfWeek.Saturday);
        if (TglSun.IsChecked == true) criteria.SelectedDaysOfWeek.Add(DayOfWeek.Sunday);

        if (CmbCategory.SelectedItem is ComboBoxItem catItem && catItem.Tag is string tag &&
            Enum.TryParse<LogCategory>(tag, out var parsedCat))
        {
            criteria.CategoryFilter = parsedCat;
        }

        return criteria;
    }

    private void RunAnalysisAndBind()
    {
        if (_currentSnapshot == null && _allParsedLogs.Count == 0)
        {
            UpdateEmptyStates();
            return;
        }

        var filter = BuildFilterCriteria();
        var result = _analyzer.Analyze(_allParsedLogs, _currentSnapshot, filter);
        _currentResult = result;

        // Header summary
        var foundCount = _currentSnapshot?.CollectedFiles.Count(f => f.Found) ?? 0;
        var totalSizeKb = (_currentSnapshot?.CollectedFiles.Where(f => f.Found).Sum(f => f.SizeBytes) ?? 0) / 1024.0;
        var hostLabel = _currentSnapshot != null
            ? $"{_currentSnapshot.TargetHost} ({(_currentSnapshot.Hostname is { Length: > 0 } h ? h : "Linux")}) · {totalSizeKb:F1} KB"
            : "로컬 분석";
        TxtHeaderTarget.Text = hostLabel;
        TxtHeaderSub.Text = $"사용자 규칙 {result.CustomRulesLoadedCount}개 적용 · 수집 파일 {foundCount}개 · 전체 {result.TotalRawLogs:N0}건 (필터 {result.FilteredLogsCount:N0}건)";

        if (_currentSnapshot?.HasSignificantClockSkew == true)
        {
            BadgeClockSkew.Visibility = Visibility.Visible;
            var days = (int)_currentSnapshot.ClockSkew!.Value.Duration().TotalDays;
            var sign = _currentSnapshot.ClockSkew.Value.TotalSeconds < 0 ? "-" : "+";
            TxtClockSkewBadge.Text = $"시계 오차 {sign}{days}일";
        }
        else
        {
            BadgeClockSkew.Visibility = Visibility.Collapsed;
        }

        // Anchor hint in filter bar
        var rangeDesc = result.FilterStartTime.HasValue && result.FilterEndTime.HasValue
            ? $" | 적용 범위: {result.FilterStartTime:yyyy-MM-dd} ~ {result.FilterEndTime:yyyy-MM-dd}"
            : "";
        TxtAnchorHint.Text = $"기준일: {result.ReferenceAnchorTime:yyyy-MM-dd} ({result.ReferenceAnchorTime.DayOfWeek.ToKoreanShort()}){rangeDesc}";

        // Tab header counts
        TabThreats.Header = $"탐지 결과 ({result.ThreatGroups.Count:N0})";
        TabIpAnalysis.Header = $"IP별 분석 ({result.UniqueIpCount:N0})";
        TabUrlAnalysis.Header = $"URL 분석 ({result.UniqueUrlCount:N0})";
        TabStatusCodes.Header = $"상태 코드 ({result.StatusCodes.Count:N0})";
        TabAllLogs.Header = $"전체 로그 ({result.FilteredLogsCount:N0})";

        // KPI Cards
        KpiTotalLogs.Text = $"{result.FilteredLogsCount:N0}건";
        var webKb = result.TotalWebBytes / 1024.0;
        KpiTotalLogsSub.Text = $"파일 {foundCount}개 · 웹 {result.WebLogsCount:N0}건 · 전송량 {(webKb >= 1024 ? $"{webKb / 1024.0:F1} MB" : $"{webKb:F1} KB")}";

        KpiThreatGroups.Text = $"{result.ThreatGroups.Count:N0}건";
        KpiThreatGroupsSub.Text = $"심각 {result.CriticalGroupCount} · 높음 {result.HighGroupCount} · 보통 {result.MediumGroupCount} · 낮음 {result.LowGroupCount}";
        if (result.ThreatGroups.Count > 0)
        {
            KpiSeverityBadge.Visibility = Visibility.Visible;
            KpiSeverityBadgeText.Text = result.HighestSeverity.ToKoreanLabel();
            KpiSeverityBadge.Background = result.HighestSeverity switch
            {
                ThreatSeverity.Critical => new SolidColorBrush(Color.FromRgb(0xDC, 0x26, 0x26)),
                ThreatSeverity.High => new SolidColorBrush(Color.FromRgb(0xEA, 0x58, 0x0C)),
                ThreatSeverity.Medium => new SolidColorBrush(Color.FromRgb(0xD9, 0x77, 0x06)),
                _ => new SolidColorBrush(Color.FromRgb(0x25, 0x63, 0xEB))
            };
        }
        else
        {
            KpiSeverityBadge.Visibility = Visibility.Collapsed;
        }

        KpiUniqueIps.Text = $"{result.UniqueIpCount:N0}개";
        KpiUniqueIpsSub.Text = $"고유 접속 URL {result.UniqueUrlCount:N0}개";

        KpiErrorRate.Text = $"{result.WebErrorRate:F1}%";
        KpiErrorRateSub.Text = $"4xx {result.Web4xxCount:N0}건 · 5xx {result.Web5xxCount:N0}건 · 인증실패 {result.AuthFailureCount:N0}건";

        KpiThreatLogs.Text = $"{result.ThreatRelatedLogsCount:N0}건";
        KpiThreatLogsSub.Text = result.EarliestLogTime.HasValue && result.LatestLogTime.HasValue
            ? $"{result.EarliestLogTime:yyyy-MM-dd HH:mm} ~ {result.LatestLogTime:yyyy-MM-dd HH:mm}"
            : "시각 정보 없음";

        // Dashboard Threat Split View
        TxtDashThreatCountBadge.Text = $"총 {result.ThreatGroups.Count:N0}개 위협 그룹";
        DgDashThreats.ItemsSource = result.ThreatGroups;
        if (result.ThreatGroups.Count > 0)
        {
            DgDashThreats.SelectedIndex = 0;
            ShowThreatDetail(result.ThreatGroups[0]);
        }
        else
        {
            ShowThreatDetail(null);
        }

        // Dashboard bottom mini tables
        DgDashTopIps.ItemsSource = result.IpAnalyses.Take(8).ToList();
        DgDashStatus.ItemsSource = result.StatusCodes.Take(8).ToList();
        DgDashSources.ItemsSource = result.SourceStats.Where(s => s.Found).Take(10).ToList();

        // Tab 2: Threat Groups
        ApplyThreatTabSeverityFilter();

        // Tab 3: IP Analysis
        DgIpAnalysis.ItemsSource = result.IpAnalyses;
        if (result.IpAnalyses.Count > 0) DgIpAnalysis.SelectedIndex = 0;
        else DgIpLogs.ItemsSource = null;

        // Tab 4: URL Analysis
        ApplyUrlFilter();

        // Tab 5: Status Codes
        DgStatusCodes.ItemsSource = result.StatusCodes;
        TxtSc2xx.Text = $"{result.StatusCodes.Where(s => s.StatusCode is >= 200 and < 300).Sum(s => s.Count):N0}건";
        TxtSc3xx.Text = $"{result.StatusCodes.Where(s => s.StatusCode is >= 300 and < 400).Sum(s => s.Count):N0}건";
        TxtSc4xx.Text = $"{result.Web4xxCount:N0}건";
        TxtSc5xx.Text = $"{result.Web5xxCount:N0}건";

        // Tab 6: Collected Files inventory (update filtered/threat counts)
        DgCollectedFiles.ItemsSource = result.SourceStats;

        // Tab 7: All Logs
        ApplyAllLogsQuickFilter();

        TxtStatusBar.Text = $"분석 완료: 사용자 정의 규칙 {result.CustomRulesLoadedCount}개 로드, 보안 위협 그룹 {result.ThreatGroups.Count}건 탐지, 분석 로그 {result.FilteredLogsCount:N0}건 ({result.AnalysisElapsedSeconds:F2}초)";
    }

    private void PopulateSystemInspectionTab(SystemInspectionSnapshot snap)
    {
        SysHostText.Text = $"{snap.Hostname} ({snap.IpAddresses})";
        SysOsText.Text = string.IsNullOrWhiteSpace(snap.OsInfo) ? snap.KernelInfo : $"{snap.OsInfo}\n{snap.KernelInfo}";
        SysTimeText.Text = $"서버: {(snap.ServerLocalTime.HasValue ? snap.ServerLocalTime.Value.ToString("yyyy-MM-dd HH:mm:ss") : "알 수 없음")}\n로컬: {snap.CollectedAtLocal:yyyy-MM-dd HH:mm:ss}";
        SysSkewText.Text = snap.ClockSkewDescription;

        DgProcesses.ItemsSource = snap.Processes;
        DgSockets.ItemsSource = snap.Sockets;
        DgPersistence.ItemsSource = snap.PersistenceChecks;
        TxtRecentFiles.Text = string.IsNullOrWhiteSpace(snap.RawRecentFilesOutput)
            ? "(최근 변경 파일 정보가 수집되지 않았거나 로컬 로그 분석 모드입니다.)"
            : snap.RawRecentFilesOutput;
    }

    private void ShowThreatDetail(ThreatGroup? group)
    {
        if (group == null)
        {
            DashDetailEmpty.Visibility = Visibility.Visible;
            DashDetailContent.Visibility = Visibility.Collapsed;
            return;
        }

        DashDetailEmpty.Visibility = Visibility.Collapsed;
        DashDetailContent.Visibility = Visibility.Visible;

        DetailSevText.Text = group.SeverityDisplay;
        DetailSevPill.Background = group.Severity switch
        {
            ThreatSeverity.Critical => new SolidColorBrush(Color.FromRgb(0xDC, 0x26, 0x26)),
            ThreatSeverity.High => new SolidColorBrush(Color.FromRgb(0xEA, 0x58, 0x0C)),
            ThreatSeverity.Medium => new SolidColorBrush(Color.FromRgb(0xD9, 0x77, 0x06)),
            ThreatSeverity.Low => new SolidColorBrush(Color.FromRgb(0x25, 0x63, 0xEB)),
            _ => new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B))
        };

        DetailTitle.Text = group.Title;
        DetailSubLine.Text = $"{group.Category} · {group.TimeRangeText}";
        DetailAttackerIp.Text = group.AttackerIp;
        DetailTarget.Text = group.TargetPathOrService;
        DetailSources.Text = group.LogSourcesSummary;
        DetailMitre.Text = group.MitreAttack;
        DetailStatus.Text = group.StatusOrStateSummary;
        DetailCount.Text = $"{group.Count:N0}건";
        DetailInterpretation.Text = group.Interpretation;
        DetailRecommendation.Text = group.Recommendation;
        DetailEvidence.Text = group.EvidencePreview;
    }

    private void DgDashThreats_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DgDashThreats.SelectedItem is ThreatGroup group)
            ShowThreatDetail(group);
    }

    private void BtnGoToThreatsTab_Click(object sender, RoutedEventArgs e)
    {
        MainTabs.SelectedItem = TabThreats;
    }

    private void ThreatSevFilter_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressFilterEvents) return;
        ApplyThreatTabSeverityFilter();
    }

    private void ApplyThreatTabSeverityFilter()
    {
        if (_currentResult == null) return;
        IEnumerable<ThreatGroup> list = _currentResult.ThreatGroups;

        if (RbSevCrit.IsChecked == true) list = list.Where(g => g.Severity == ThreatSeverity.Critical);
        else if (RbSevHigh.IsChecked == true) list = list.Where(g => g.Severity == ThreatSeverity.High);
        else if (RbSevMed.IsChecked == true) list = list.Where(g => g.Severity == ThreatSeverity.Medium);
        else if (RbSevLow.IsChecked == true) list = list.Where(g => g.Severity == ThreatSeverity.Low);

        var materialized = list.ToList();
        DgAllThreats.ItemsSource = materialized;
        TxtThreatTabSummary.Text = $"표시 중: {materialized.Count:N0}개 위협 그룹 (총 {materialized.Sum(g => g.Count):N0}건)";
        if (materialized.Count > 0) DgAllThreats.SelectedIndex = 0;
        else DgThreatMatchedLogs.ItemsSource = null;
    }

    private void DgAllThreats_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DgAllThreats.SelectedItem is ThreatGroup g)
        {
            TxtSelectedThreatHeader.Text = $"[{g.SeverityDisplay}] {g.Title} ({g.Count:N0}건) — MITRE: {g.MitreAttack}";
            TxtSelectedThreatInterp.Text = g.Interpretation;
            if (g.MatchedLogs.Count > 0)
            {
                DgThreatMatchedLogs.ItemsSource = g.MatchedLogs.Take(1500).ToList();
            }
            else
            {
                // Volatile / persistence threat without line-based LogEntry
                DgThreatMatchedLogs.ItemsSource = g.EvidenceLines.Select((line, i) => new LogEntry
                {
                    Id = i + 1,
                    Timestamp = g.FirstSeen,
                    SourceFile = g.LogSourcesSummary,
                    Service = g.Category,
                    SourceIp = g.AttackerIp,
                    RawLine = line,
                    Message = line,
                    Severity = g.Severity
                }).ToList();
            }
        }
    }

    private void DgIpAnalysis_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_currentResult == null) return;
        if (DgIpAnalysis.SelectedItem is IpAnalysisItem ip)
        {
            var matched = _currentResult.FilteredLogs
                .Where(l => string.Equals(l.SourceIp, ip.IpAddress, StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(l => l.Timestamp)
                .Take(2000)
                .ToList();
            TxtSelectedIpHeader.Text = $"IP {ip.IpAddress} 활동 로그 ({matched.Count:N0}건 표시 / 전체 {ip.TotalEvents:N0}건) · 주요 공격: {ip.TopAttackTypes}";
            DgIpLogs.ItemsSource = matched;
        }
    }

    private void TxtUrlSearch_TextChanged(object sender, TextChangedEventArgs e) => ApplyUrlFilter();
    private void ChkUrlThreatOnly_Changed(object sender, RoutedEventArgs e) => ApplyUrlFilter();

    private void ApplyUrlFilter()
    {
        if (_currentResult == null) return;
        IEnumerable<UrlAnalysisItem> list = _currentResult.UrlAnalyses;

        if (ChkUrlThreatOnly.IsChecked == true)
            list = list.Where(u => u.ThreatHits > 0);

        var kw = TxtUrlSearch.Text?.Trim();
        if (!string.IsNullOrWhiteSpace(kw))
        {
            list = list.Where(u => u.Url.Contains(kw, StringComparison.OrdinalIgnoreCase) ||
                                   u.ThreatTagsSummary.Contains(kw, StringComparison.OrdinalIgnoreCase));
        }

        DgUrlAnalysis.ItemsSource = list.Take(3000).ToList();
    }

    private void AllLogsQuickFilter_Changed(object sender, RoutedEventArgs e) => ApplyAllLogsQuickFilter();
    private void TxtAllLogsSearch_TextChanged(object sender, TextChangedEventArgs e) => ApplyAllLogsQuickFilter();

    private void ApplyAllLogsQuickFilter()
    {
        if (_currentResult == null) return;
        IEnumerable<LogEntry> list = _currentResult.FilteredLogs;

        if (ChkAllLogsThreatOnly.IsChecked == true)
            list = list.Where(l => l.IsThreatRelated);

        var kw = TxtAllLogsSearch.Text?.Trim();
        if (!string.IsNullOrWhiteSpace(kw))
        {
            list = list.Where(l => l.RawLine.Contains(kw, StringComparison.OrdinalIgnoreCase) ||
                                   l.SourceIp.Contains(kw, StringComparison.OrdinalIgnoreCase) ||
                                   l.Service.Contains(kw, StringComparison.OrdinalIgnoreCase));
        }

        var materialized = list.Take(5000).ToList();
        DgAllLogs.ItemsSource = materialized;
        var totalMatching = list.Count();
        TxtAllLogsCountNote.Text = totalMatching > 5000
            ? $"성능 보호를 위해 상위 5,000건 표시 중 (필터 일치 총 {totalMatching:N0}건)"
            : $"총 {materialized.Count:N0}건 표시 중";
    }

    private void DgAllLogs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DgAllLogs.SelectedItem is LogEntry entry)
            TxtSelectedRawLine.Text = $"[{entry.SourceFile}] {entry.RawLine}";
    }

    // ==================== FILTER BAR EVENTS ====================
    private void FilterPreset_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressFilterEvents) return;
        RunAnalysisAndBind();
    }

    private void FilterDate_Changed(object? sender, SelectionChangedEventArgs e)
    {
        if (_suppressFilterEvents) return;
        _suppressFilterEvents = true;
        RbCustomRange.IsChecked = true;
        _suppressFilterEvents = false;
        RunAnalysisAndBind();
    }

    private void FilterControl_Changed(object sender, RoutedEventArgs e)
    {
        if (_suppressFilterEvents) return;
        RunAnalysisAndBind();
    }

    private void WeekdayToggle_Click(object sender, RoutedEventArgs e)
    {
        if (_suppressFilterEvents) return;
        RunAnalysisAndBind();
    }

    private void BtnAllWeekdays_Click(object sender, RoutedEventArgs e)
    {
        _suppressFilterEvents = true;
        SetAllWeekdays(true);
        _suppressFilterEvents = false;
        RunAnalysisAndBind();
    }

    private void SetAllWeekdays(bool isChecked)
    {
        TglMon.IsChecked = isChecked;
        TglTue.IsChecked = isChecked;
        TglWed.IsChecked = isChecked;
        TglThu.IsChecked = isChecked;
        TglFri.IsChecked = isChecked;
        TglSat.IsChecked = isChecked;
        TglSun.IsChecked = isChecked;
    }

    private void TxtGlobalSearch_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) RunAnalysisAndBind();
    }

    private void BtnApplyFilter_Click(object sender, RoutedEventArgs e) => RunAnalysisAndBind();

    private void BtnResetFilter_Click(object sender, RoutedEventArgs e)
    {
        _suppressFilterEvents = true;
        RbAll.IsChecked = true;
        SetAllWeekdays(true);
        CmbCategory.SelectedIndex = 0;
        CmbTimeRef.SelectedIndex = 0;
        ChkExcludeIp.IsChecked = false;
        TxtGlobalSearch.Text = "";
        _suppressFilterEvents = false;
        RunAnalysisAndBind();
    }

    // ==================== HEADER SECONDARY BUTTONS ====================
    private void BtnReapplyRules_Click(object sender, RoutedEventArgs e)
    {
        RunAnalysisAndBind();
    }

    private void BtnOpenRulesFolder_Click(object sender, RoutedEventArgs e)
    {
        var dir = ThreatDetectionEngine.GetRulesDirectory();
        _ = new ThreatDetectionEngine().LoadCustomRules();
        Process.Start(new ProcessStartInfo("explorer.exe", dir) { UseShellExecute = true });
    }

    private void BtnSaveSnapshot_Click(object sender, RoutedEventArgs e)
    {
        if (_currentSnapshot == null)
        {
            MessageBox.Show(this, "저장할 수집 스냅샷이 없습니다. 먼저 SSH 원격 수집을 실행하세요.", "스냅샷 저장", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var dlg = new OpenFolderDialog { Title = "스냅샷을 저장할 상위 폴더 선택" };
        if (dlg.ShowDialog(this) == true)
        {
            var folderName = $"snapshot_{_currentSnapshot.TargetHost}_{DateTime.Now:yyyyMMdd_HHmmss}".Replace(':', '_');
            var targetDir = Path.Combine(dlg.FolderName, folderName);
            SnapshotStorageService.SaveSnapshot(_currentSnapshot, targetDir);
            TxtStatusBar.Text = $"스냅샷 저장 완료: {targetDir}";
            MessageBox.Show(this, $"스냅샷이 저장되었습니다.\n{targetDir}", "저장 완료", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private void BtnExportHtml_Click(object sender, RoutedEventArgs e)
    {
        if (_currentResult == null)
        {
            MessageBox.Show(this, "내보낼 분석 결과가 없습니다.", "HTML 보고서", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var dlg = new SaveFileDialog
        {
            Title = "HTML 침해 분석 보고서 저장",
            Filter = "HTML 보고서 (*.html)|*.html",
            FileName = $"linux_threat_report_{_currentSnapshot?.TargetHost ?? "local"}_{DateTime.Now:yyyyMMdd_HHmm}.html"
        };
        if (dlg.ShowDialog(this) == true)
        {
            ReportExporter.ExportHtmlReport(dlg.FileName, _currentSnapshot, _currentResult, BuildFilterCriteria());
            TxtStatusBar.Text = $"HTML 보고서 저장 완료: {dlg.FileName}";
            var open = MessageBox.Show(this, "HTML 보고서가 생성되었습니다. 브라우저에서 바로 여시겠습니까?", "보고서 생성 완료", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (open == MessageBoxResult.Yes)
                Process.Start(new ProcessStartInfo(dlg.FileName) { UseShellExecute = true });
        }
    }

    private void BtnExportCsv_Click(object sender, RoutedEventArgs e)
    {
        if (_currentResult == null)
        {
            MessageBox.Show(this, "내보낼 분석 결과가 없습니다.", "CSV 내보내기", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var dlg = new SaveFileDialog
        {
            Title = "보안 위협 탐지 결과 CSV 저장",
            Filter = "CSV 파일 (*.csv)|*.csv",
            FileName = $"linux_threats_{_currentSnapshot?.TargetHost ?? "local"}_{DateTime.Now:yyyyMMdd_HHmm}.csv"
        };
        if (dlg.ShowDialog(this) == true)
        {
            ReportExporter.ExportThreatsCsv(dlg.FileName, _currentResult);
            TxtStatusBar.Text = $"CSV 저장 완료: {dlg.FileName}";
        }
    }

    // ==================== ZOOM CONTROLS (Button + Ctrl+Wheel + Shortcuts) ====================
    private const double MinZoom = 0.70;
    private const double MaxZoom = 1.60;
    private const double ZoomStep = 0.05;

    private void Window_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            double delta = e.Delta > 0 ? ZoomStep : -ZoomStep;
            SetZoom(Math.Clamp(_zoomScale + delta, MinZoom, MaxZoom));
            e.Handled = true;
        }
    }

    private void Window_PreviewMouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Middle &&
            (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            SetZoom(1.0);
            e.Handled = true;
        }
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Control) != ModifierKeys.Control)
            return;

        if (e.Key is Key.OemPlus or Key.Add)
        {
            SetZoom(Math.Clamp(_zoomScale + ZoomStep, MinZoom, MaxZoom));
            e.Handled = true;
        }
        else if (e.Key is Key.OemMinus or Key.Subtract)
        {
            SetZoom(Math.Clamp(_zoomScale - ZoomStep, MinZoom, MaxZoom));
            e.Handled = true;
        }
        else if (e.Key is Key.D0 or Key.NumPad0)
        {
            SetZoom(1.0);
            e.Handled = true;
        }
    }

    private void BtnZoomIn_Click(object sender, RoutedEventArgs e) => SetZoom(Math.Clamp(_zoomScale + ZoomStep, MinZoom, MaxZoom));
    private void BtnZoomOut_Click(object sender, RoutedEventArgs e) => SetZoom(Math.Clamp(_zoomScale - ZoomStep, MinZoom, MaxZoom));
    private void BtnZoomReset_Click(object sender, RoutedEventArgs e) => SetZoom(1.0);

    private void SetZoom(double scale)
    {
        _zoomScale = Math.Round(scale, 2);
        UiScaleTransform.ScaleX = _zoomScale;
        UiScaleTransform.ScaleY = _zoomScale;
        TxtZoomPct.Text = $"{(int)Math.Round(_zoomScale * 100)}%";
    }

    private void UpdateEmptyStates()
    {
        ShowThreatDetail(null);
    }
}
