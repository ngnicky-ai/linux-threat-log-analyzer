using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using LinuxThreatAnalyzer.Models;
using LinuxThreatAnalyzer.Services;
using Microsoft.Win32;

namespace LinuxThreatAnalyzer.Views;

public partial class SshConnectDialog : Window
{
    private readonly List<CandidateGroupViewItem> _groupItems;
    private readonly SshForensicCollector _collector = new();
    private CancellationTokenSource? _cts;
    private double _dialogZoom = 1.0;

    public SystemInspectionSnapshot? CollectedSnapshot { get; private set; }
    public SshConnectionOptions LastOptions { get; private set; }

    public SshConnectDialog(SshConnectionOptions? initialOptions = null)
    {
        InitializeComponent();

        LastOptions = initialOptions ?? new SshConnectionOptions();
        TxtHost.Text = LastOptions.Host;
        TxtPort.Text = LastOptions.Port.ToString();
        TxtUser.Text = LastOptions.Username;
        PwdPassword.Password = LastOptions.Password;
        ChkUseSudo.IsChecked = LastOptions.UseSudo;
        TxtKeyPath.Text = LastOptions.PrivateKeyPath ?? "";
        TxtMaxLines.Text = LastOptions.MaxLinesPerLog.ToString();
        ChkRotated.IsChecked = LastOptions.CollectRotatedLogs;
        ChkVolatile.IsChecked = LastOptions.CollectVolatileSystemInfo;
        TxtExtraPaths.Text = LastOptions.CustomExtraPaths;

        var defaultGroups = LogPathCatalog.CreateDefaultGroups();
        _groupItems = defaultGroups.Select(g => new CandidateGroupViewItem(g)).ToList();
        ListCandidateGroups.ItemsSource = _groupItems;
    }

    private SshConnectionOptions BuildOptions()
    {
        int.TryParse(TxtPort.Text.Trim(), out var port);
        if (port <= 0) port = 22;
        int.TryParse(TxtMaxLines.Text.Trim(), out var maxLines);
        if (maxLines < 500) maxLines = 15000;

        return new SshConnectionOptions
        {
            Host = TxtHost.Text.Trim(),
            Port = port,
            Username = TxtUser.Text.Trim(),
            Password = PwdPassword.Password,
            UseSudo = ChkUseSudo.IsChecked == true,
            PrivateKeyPath = string.IsNullOrWhiteSpace(TxtKeyPath.Text) ? null : TxtKeyPath.Text.Trim(),
            MaxLinesPerLog = maxLines,
            CollectRotatedLogs = ChkRotated.IsChecked == true,
            CollectVolatileSystemInfo = ChkVolatile.IsChecked == true,
            CustomExtraPaths = TxtExtraPaths.Text ?? ""
        };
    }

    private void BtnBrowseKey_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFileDialog
        {
            Title = "SSH 개인키 파일 선택",
            Filter = "SSH 키 파일 (*.*)|*.*|PEM 파일 (*.pem)|*.pem"
        };
        if (dlg.ShowDialog(this) == true)
            TxtKeyPath.Text = dlg.FileName;
    }

    private async void BtnTestConn_Click(object sender, RoutedEventArgs e)
    {
        var opts = BuildOptions();
        if (string.IsNullOrWhiteSpace(opts.Host) || string.IsNullOrWhiteSpace(opts.Username))
        {
            MessageBox.Show(this, "호스트 IP와 사용자 계정을 입력하세요.", "입력 확인", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        BtnTestConn.IsEnabled = false;
        BorderTestResult.Visibility = Visibility.Visible;
        BorderTestResult.Background = new SolidColorBrush(Color.FromRgb(0xF8, 0xFA, 0xFC));
        TxtTestResult.Foreground = new SolidColorBrush(Color.FromRgb(0x33, 0x41, 0x55));
        TxtTestResult.Text = $"{opts.Username}@{opts.Host}:{opts.Port} 에 연결 테스트 중...";

        var (ok, msg) = await _collector.TestConnectionAsync(opts);

        BorderTestResult.Background = ok
            ? new SolidColorBrush(Color.FromRgb(0xEC, 0xFD, 0xF5))
            : new SolidColorBrush(Color.FromRgb(0xFE, 0xF2, 0xF2));
        TxtTestResult.Foreground = ok
            ? new SolidColorBrush(Color.FromRgb(0x04, 0x78, 0x57))
            : new SolidColorBrush(Color.FromRgb(0xB9, 0x1C, 0x1C));
        TxtTestResult.Text = msg;
        BtnTestConn.IsEnabled = true;
    }

    private async void BtnStartCollect_Click(object sender, RoutedEventArgs e)
    {
        var opts = BuildOptions();
        if (string.IsNullOrWhiteSpace(opts.Host) || string.IsNullOrWhiteSpace(opts.Username))
        {
            MessageBox.Show(this, "호스트 IP와 사용자 계정을 입력하세요.", "입력 확인", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        LastOptions = opts;
        SetBusy(true);
        _cts = new CancellationTokenSource();

        var progress = new Progress<CollectionProgress>(p =>
        {
            TxtProgressStage.Text = p.Stage;
            TxtProgressPct.Text = $"{p.Percent}%";
            ProgressBarCollect.Value = p.Percent;
            TxtProgressDetail.Text = p.Detail;
        });

        try
        {
            var groups = _groupItems.Select(x => x.ToModel()).ToList();
            CollectedSnapshot = await _collector.CollectAllAsync(opts, groups, progress, _cts.Token);
            DialogResult = true;
            Close();
        }
        catch (OperationCanceledException)
        {
            TxtProgressStage.Text = "수집이 취소되었습니다.";
            TxtProgressDetail.Text = "";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"SSH 원격 수집 중 오류가 발생했습니다:\n\n{ex.Message}", "수집 오류", MessageBoxButton.OK, MessageBoxImage.Error);
            TxtProgressStage.Text = "수집 실패";
            TxtProgressDetail.Text = ex.Message;
        }
        finally
        {
            SetBusy(false);
            _cts?.Dispose();
            _cts = null;
        }
    }

    private void BtnCancel_Click(object sender, RoutedEventArgs e)
    {
        if (_cts != null)
        {
            _cts.Cancel();
            BtnCancel.IsEnabled = false;
        }
        else
        {
            DialogResult = false;
            Close();
        }
    }

    private void Dialog_PreviewMouseWheel(object sender, MouseWheelEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            SetDialogZoom(Math.Clamp(_dialogZoom + (e.Delta > 0 ? 0.05 : -0.05), 0.70, 1.60));
            e.Handled = true;
        }
    }

    private void Dialog_PreviewMouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Middle &&
            (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            SetDialogZoom(1.0);
            e.Handled = true;
        }
    }

    private void Dialog_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if ((Keyboard.Modifiers & ModifierKeys.Control) != ModifierKeys.Control) return;
        if (e.Key is Key.OemPlus or Key.Add) { SetDialogZoom(Math.Clamp(_dialogZoom + 0.05, 0.70, 1.60)); e.Handled = true; }
        else if (e.Key is Key.OemMinus or Key.Subtract) { SetDialogZoom(Math.Clamp(_dialogZoom - 0.05, 0.70, 1.60)); e.Handled = true; }
        else if (e.Key is Key.D0 or Key.NumPad0) { SetDialogZoom(1.0); e.Handled = true; }
    }

    private void SetDialogZoom(double scale)
    {
        _dialogZoom = Math.Round(scale, 2);
        DialogScaleTransform.ScaleX = _dialogZoom;
        DialogScaleTransform.ScaleY = _dialogZoom;
    }

    private void SetBusy(bool busy)
    {
        BtnStartCollect.IsEnabled = !busy;
        BtnTestConn.IsEnabled = !busy;
        TxtHost.IsEnabled = !busy;
        TxtPort.IsEnabled = !busy;
        TxtUser.IsEnabled = !busy;
        PwdPassword.IsEnabled = !busy;
        ChkUseSudo.IsEnabled = !busy;
        BorderProgress.Visibility = busy ? Visibility.Visible : BorderProgress.Visibility;
        BtnCancel.Content = busy ? "중단" : "취소";
    }

    private sealed class CandidateGroupViewItem
    {
        private readonly LogPathCandidateGroup _model;
        public CandidateGroupViewItem(LogPathCandidateGroup model) => _model = model;

        public string Name => _model.Name;
        public string Description => _model.Description;
        public bool IsEnabled
        {
            get => _model.IsEnabled;
            set => _model.IsEnabled = value;
        }

        public string PathsPreview
        {
            get
            {
                var all = _model.CandidatePaths.Concat(_model.GlobPatterns).ToList();
                var preview = string.Join(", ", all.Take(6));
                return all.Count > 6 ? $"{preview} 외 {all.Count - 6}개 후보 경로" : preview;
            }
        }

        public LogPathCandidateGroup ToModel() => _model;
    }
}
