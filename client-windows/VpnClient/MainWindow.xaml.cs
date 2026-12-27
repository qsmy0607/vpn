using System.Net.NetworkInformation;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using VpnClient.Models;
using VpnClient.Services;

namespace VpnClient;

public partial class MainWindow : Window
{
    private readonly VpnApiClient _api = new();
    private readonly WireGuardTunnelController _tunnel = new();
    private readonly DispatcherTimer _healthTimer;
    private ClientSecurityManager.PersistedClientState _state;
    private List<ClientNodeItem> _nodes = [];
    private ClientNodeItem? _selectedNode;
    private bool _isConnecting;
    private bool _closing;
    private bool _handoff;
    private readonly DispatcherTimer _updates = new() { Interval = TimeSpan.FromHours(1) };
    private bool _checkingUpdate, _installing;
    private Version? _deferred;
    private bool _checkingHealth;
    private bool _suppressSelectionEvent;
    private bool _isLoginPasswordVisible;
    private bool _syncingPasswordBoxes;

    private static readonly Brush ActivePillBrush = new SolidColorBrush(Color.FromRgb(194, 203, 248));
    private static readonly Brush IndigoBrush = new SolidColorBrush(Color.FromRgb(76, 95, 213));

    public MainWindow()
    {
        InitializeComponent();
        BuildLabel.Text = $"岚途 VPN   ·   v{typeof(App).Assembly.GetName().Version?.ToString(3)}   ·   Windows {System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}";
        _state = ClientSecurityManager.LoadState();

        TxtUsername.Text = _state.Username;
        ChkAutoReconnect.IsChecked = _state.AutoReconnect;
        ChkIpv6Block.IsChecked = _state.BlockUntunneledIpv6;
        ChkStartup.IsChecked = ClientSecurityManager.IsLaunchOnStartupEnabled();

        UpdateRoutingSegmentUi(_state.RoutingMode);
        SwitchNavTab("home");

        _healthTimer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(6)
        };
        _healthTimer.Tick += HealthTimer_Tick;

        NetworkChange.NetworkAddressChanged += (_, _) =>
        {
            Dispatcher.InvokeAsync(async () =>
            {
                if (_tunnel.IsTunnelActive && _state.AutoReconnect)
                {
                    await RefreshEgressStatusAsync();
                }
            });
        };

        Loaded += MainWindow_Loaded;
        Closing += MainWindow_Closing;
    }

    // ==================== 自定义无边框标题栏控制 (拖拽 / 置顶 / 最小化 / 最大化 / 关闭) ====================
    private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2)
        {
            BtnMaximize_Click(sender, e);
        }
        else if (e.ButtonState == MouseButtonState.Pressed)
        {
            DragMove();
        }
    }

    private void BtnPin_Click(object sender, RoutedEventArgs e)
    {
        Topmost = !Topmost;
        PinIconPath.Fill = Topmost ? IndigoBrush : Brushes.Transparent;
        PinIconPath.Stroke = Topmost ? IndigoBrush : new SolidColorBrush(Color.FromRgb(55, 58, 71));
    }

    private void BtnMinimize_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void BtnMaximize_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void BtnClose_Click(object sender, RoutedEventArgs e) => Close();

    // ==================== 左侧导航切换 (主页 / 服务器 / 我的) ====================
    private void SwitchNavTab(string tab)
    {
        HomePage.Visibility = tab == "home" ? Visibility.Visible : Visibility.Collapsed;
        ServersPage.Visibility = tab == "servers" ? Visibility.Visible : Visibility.Collapsed;
        ProfilePage.Visibility = tab == "profile" ? Visibility.Visible : Visibility.Collapsed;

        BtnNavHome.Tag = tab == "home" ? ActivePillBrush : Brushes.Transparent;
        BtnNavServers.Tag = tab == "servers" ? ActivePillBrush : Brushes.Transparent;
        BtnNavProfile.Tag = tab == "profile" ? ActivePillBrush : Brushes.Transparent;
    }

    private void NavHome_Click(object sender, RoutedEventArgs e) => SwitchNavTab("home");
    private void NavServers_Click(object sender, RoutedEventArgs e) => SwitchNavTab("servers");
    private void NavProfile_Click(object sender, RoutedEventArgs e) => SwitchNavTab("profile");
    private void CurrentNodeCard_Click(object sender, MouseButtonEventArgs e) => SwitchNavTab("servers");

    private async void TunnelPill_Click(object sender, MouseButtonEventArgs e)
    {
        await RefreshEgressStatusAsync();
        ShowRuntimeBanner(TxtIpv6Notice.Text, isDanger: false, autoHideSeconds: 4);
    }

    // ==================== 规则 / 全局 分段模式切换 ====================
    private async void SegRule_Click(object sender, MouseButtonEventArgs e) => await SetRoutingModeAsync("rule");
    private async void SegGlobal_Click(object sender, MouseButtonEventArgs e) => await SetRoutingModeAsync("global");

    private async Task SetRoutingModeAsync(string mode)
    {
        if (_state.RoutingMode == mode) return;
        _state.RoutingMode = mode;
        ClientSecurityManager.SaveState(_state);
        UpdateRoutingSegmentUi(mode);

        // 若已处于连接状态，自动按新路由模式热切换隧道
        if (_tunnel.IsTunnelActive && _selectedNode != null && !_isConnecting)
        {
            await ConnectOrSwitchToNodeAsync(_selectedNode, isSwitch: true);
        }
    }

    private void UpdateRoutingSegmentUi(string mode)
    {
        bool isRule = mode == "rule";
        SegRuleBg.Background = isRule ? IndigoBrush : Brushes.Transparent;
        SegRuleText.Foreground = isRule ? Brushes.White : new SolidColorBrush(Color.FromRgb(38, 41, 52));
        SegRuleText.FontWeight = isRule ? FontWeights.Bold : FontWeights.Normal;

        SegGlobalBg.Background = !isRule ? IndigoBrush : Brushes.Transparent;
        SegGlobalText.Foreground = !isRule ? Brushes.White : new SolidColorBrush(Color.FromRgb(38, 41, 52));
        SegGlobalText.FontWeight = !isRule ? FontWeights.Bold : FontWeights.Normal;

        TxtTunnelBadge.Text = isRule ? "规则分流" : "全局隧道";
    }

    // ==================== 自动会话恢复与登录 ====================
    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        Loaded -= MainWindow_Loaded;
        _updates.Tick += async (_, _) => await CheckUpdateAsync(false);
        _updates.Start();
        var savedJwt = ClientSecurityManager.UnprotectStringDpapi(_state.EncryptedJwt);
        if (!string.IsNullOrWhiteSpace(savedJwt))
        {
            _api.JwtToken = savedJwt;
            try
            {
                await EnterDashboardAsync(_state.Username);
                if (App.ResumeNodeId is string id)
                {
                    var requested = _nodes.FirstOrDefault(n => n.Id == id);
                    if (requested != null && !_isConnecting && !_tunnel.IsTunnelActive)
                        await ConnectOrSwitchToNodeAsync(requested, isSwitch: false);
                    else
                        ShowRuntimeBanner("请重新选择节点并点击连接。", isDanger: false);
                }
            }
            catch (Exception error)
            {
                ClientLog.Write("session.restore", error);
                _api.JwtToken = null;
                _state.EncryptedJwt = null;
                ClientSecurityManager.SaveState(_state);
            }
        }
        if (App.ResumeNodeId == null) await CheckUpdateAsync(false);
    }

    private async void CheckUpdate_Click(object sender, RoutedEventArgs e) => await CheckUpdateAsync(true);

    private async Task CheckUpdateAsync(bool manual)
    {
        if (_checkingUpdate || _closing || _isConnecting || !IsLoaded) return;
        _checkingUpdate = true;
        try
        {
            var update = await DesktopUpdate.CheckAsync();
            if (!IsLoaded || _closing || _isConnecting) return;
            if (update == null)
            {
                if (manual) MessageBox.Show(this, "已是最新版本。", "岚途 VPN");
                return;
            }
            if (!manual && _deferred == update.Version) return;
            if (MessageBox.Show(this, $"发现新版本 {update.Version}，约 {update.Size / 1048576.0:F1} MB。\n\n下载并校验完成后将断开 VPN，退出客户端并自动安装。安装结束后请重新打开岚途 VPN。\n\n现在更新吗？",
                "岚途 VPN 更新", MessageBoxButton.YesNo, MessageBoxImage.Information) != MessageBoxResult.Yes)
            {
                _deferred = update.Version;
                return;
            }
            _installing = true;
            IsEnabled = false;
            int lastPercent = -1;
            var path = await update.DownloadAsync(percent =>
            {
                if (lastPercent == percent) return;
                lastPercent = percent;
                Title = $"岚途 VPN · 下载更新 {percent}%";
                if (MainPanel.IsVisible) ShowRuntimeBanner($"下载更新中 {percent}%", false);
                else if (LoginPanel.IsVisible) LoginHint.Text = $"下载更新中 {percent}%";
                else BuildLabel.Text = $"下载更新中 {percent}%";
            });
            if (_isConnecting || (_checkingHealth && !_tunnel.IsTunnelActive))
                throw new InvalidOperationException();
            _healthTimer.Stop();
            if (_tunnel.IsTunnelActive || _tunnel.IsUsingNativeService)
            {
                await _tunnel.DisconnectAsync();
                UpdateDisconnectedUi();
            }
            else if (WireGuardTunnelController.HasPreviousService())
            {
                MessageBox.Show(this, "请先断开上次的连接，再点击「检查更新」。", "岚途 VPN");
                return;
            }
            using var locked = System.IO.File.OpenRead(path);
            await update.VerifyAsync(locked);
            var installer = new System.Diagnostics.ProcessStartInfo(
                System.IO.Path.Combine(Environment.SystemDirectory, "msiexec.exe"))
            {
                UseShellExecute = true, Verb = "runas",
                Arguments = $"/i \"{path}\" /passive /norestart"
            };
            using var process = System.Diagnostics.Process.Start(installer) ?? throw new InvalidOperationException();
            ClientLog.Write("update.install.started");
            _handoff = true;
            Application.Current.Shutdown();
        }
        catch (Exception error)
        {
            ClientLog.Write("update.failed", error, level: "WARN");
            if (IsLoaded && (manual || _installing))
                MessageBox.Show(this, "更新未完成，当前版本仍可使用。请稍后重试。", "岚途 VPN");
            if (_installing && MainPanel.IsVisible) _healthTimer.Start();
        }
        finally
        {
            if (_installing && !_handoff)
            {
                IsEnabled = true;
                Title = "岚途 VPN";
                LoginHint.Text = "登录后点击开始即可一键连接";
                RuntimeBanner.Visibility = Visibility.Collapsed;
                BuildLabel.Text = $"岚途 VPN   ·   v{typeof(App).Assembly.GetName().Version?.ToString(3)}";
            }
            _checkingUpdate = _installing = false;
        }
    }

    private async void MainWindow_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_handoff) return;
        if (_closing || _isConnecting || _installing)
        {
            e.Cancel = true;
            return;
        }
        _healthTimer.Stop();
        if (!_tunnel.IsTunnelActive && !_tunnel.IsUsingNativeService) return;
        e.Cancel = true;
        _closing = true;
        IsEnabled = false;
        var node = _tunnel.ActiveNode?.Id;
        try
        {
            await Task.Yield();
            await _tunnel.DisconnectAsync();
            if (node != null)
                try { await _api.ReportEventAsync("disconnect", node).WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            Closing -= MainWindow_Closing;
            Close();
        }
        catch (Exception error)
        {
            ClientLog.Write("exit.cleanup.failed", error);
            IsEnabled = true;
            _closing = false;
            ShowRuntimeBanner("连接尚未关闭，请重试。", isDanger: true);
        }
    }

    private void TxtPassword_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (_syncingPasswordBoxes) return;
        _syncingPasswordBoxes = true;
        TxtPasswordPlain.Text = TxtPassword.Password;
        _syncingPasswordBoxes = false;
    }

    private void TxtPasswordPlain_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_syncingPasswordBoxes) return;
        _syncingPasswordBoxes = true;
        TxtPassword.Password = TxtPasswordPlain.Text;
        _syncingPasswordBoxes = false;
    }

    private void BtnToggleLoginPwd_Click(object sender, RoutedEventArgs e)
    {
        _isLoginPasswordVisible = !_isLoginPasswordVisible;
        if (_isLoginPasswordVisible)
        {
            _syncingPasswordBoxes = true;
            TxtPasswordPlain.Text = TxtPassword.Password;
            _syncingPasswordBoxes = false;

            TxtPassword.Visibility = Visibility.Collapsed;
            TxtPasswordPlain.Visibility = Visibility.Visible;
            BtnToggleLoginPwd.Tag = "Visible";
            TxtPasswordPlain.Focus();
            TxtPasswordPlain.CaretIndex = TxtPasswordPlain.Text.Length;
        }
        else
        {
            _syncingPasswordBoxes = true;
            TxtPassword.Password = TxtPasswordPlain.Text;
            _syncingPasswordBoxes = false;

            TxtPasswordPlain.Visibility = Visibility.Collapsed;
            TxtPassword.Visibility = Visibility.Visible;
            BtnToggleLoginPwd.Tag = null;
            TxtPassword.Focus();
        }
    }

    private void LoginInput_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && BtnLogin.IsEnabled)
        {
            BtnLogin_Click(sender, e);
        }
    }

    private void Register_Click(object sender, RoutedEventArgs e)
    {
        if (!BtnLogin.IsEnabled) return;
        WelcomePanel.Visibility = LoginPanel.Visibility = Visibility.Collapsed;
        TxtPassword.Clear();
        TxtPasswordPlain.Clear();
        RegisterError.Visibility = Visibility.Collapsed;
        RegisterPanel.Visibility = Visibility.Visible;
        NewUsername.Focus();
    }

    private async void SubmitRegister_Click(object sender, RoutedEventArgs e)
    {
        if (!RegisterPanel.IsEnabled) return;
        var name = NewUsername.Text.Trim();
        var password = NewPassword.Password;
        RegisterError.Visibility = Visibility.Visible;
        if (!System.Text.RegularExpressions.Regex.IsMatch(name, @"^[a-zA-Z0-9_]{4,32}$"))
        {
            RegisterError.Text = "账号限 4–32 位字母、数字或下划线。";
            return;
        }
        if (password.Trim().Length < 10 || password != NewConfirmation.Password)
        {
            RegisterError.Text = password.Trim().Length < 10 ? "密码至少需要 10 位。" : "两次输入的密码不一致。";
            return;
        }
        RegisterError.Visibility = Visibility.Collapsed;
        RegisterPanel.IsEnabled = false;
        SubmitRegister.Content = "提交中…";
        try
        {
            await _api.RegisterAsync(name, password);
            TxtUsername.Text = name;
            OpenLogin_Click(sender, e);
            LoginHint.Text = "注册成功，管理员启用账号后即可登录。";
            TxtPassword.Focus();
        }
        catch (Exception error)
        {
            ClientLog.Write("registration.failed", error);
            RegisterError.Text = error switch
            {
                ApiException { StatusCode: 409 } => "账号已被使用，请更换账号。",
                ApiException { StatusCode: 429 } => "注册请求过多，请稍后重试。",
                ApiException { StatusCode: 404 } => "服务暂未开放注册，请联系管理员。",
                _ => "注册未完成，请检查网络后重试。"
            };
            RegisterError.Visibility = Visibility.Visible;
        }
        finally
        {
            RegisterPanel.IsEnabled = true;
            SubmitRegister.Content = "注册账号";
        }
    }

    private void OpenLogin_Click(object sender, RoutedEventArgs e)
    {
        NewPassword.Clear();
        NewConfirmation.Clear();
        RegisterPanel.Visibility = LoginAlertBanner.Visibility = Visibility.Collapsed;
        LoginHint.Text = "登录后点击开始即可一键连接";
        WelcomePanel.Visibility = Visibility.Collapsed;
        LoginPanel.Visibility = Visibility.Visible;
        TxtUsername.Focus();
    }

    private void BackToWelcome_Click(object sender, RoutedEventArgs e)
    {
        if (!BtnLogin.IsEnabled) return;
        TxtPassword.Clear();
        TxtPasswordPlain.Clear();
        LoginAlertBanner.Visibility = Visibility.Collapsed;
        LoginPanel.Visibility = Visibility.Collapsed;
        WelcomePanel.Visibility = Visibility.Visible;
    }

    private async void BtnLogin_Click(object sender, RoutedEventArgs e)
    {
        ClientLog.Write("login.start");
        LoginAlertBanner.Visibility = Visibility.Collapsed;
        var username = TxtUsername.Text.Trim();
        var password = _isLoginPasswordVisible ? TxtPasswordPlain.Text : TxtPassword.Password;

        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            ShowLoginError("请输入账号和密码");
            ClientLog.Write("login.missing_fields", level: "WARN");
            return;
        }

        BtnLogin.IsEnabled = false;
        BtnLogin.Content = "登录中...";

        try
        {
            LoginResponse res;
            try
            {
                res = await _api.LoginAsync(
                    username,
                    password,
                    Environment.MachineName,
                    _state.DeviceFingerprint,
                    _state.WgPublicKey!);
            }
            catch (ApiException ex) when (ex.ErrorCode is "KEY_ALREADY_USED_OR_REVOKED" or "DUPLICATE_KEY")
            {
                ClientSecurityManager.RotateWireGuardKeyPair(_state);
                res = await _api.LoginAsync(
                    username,
                    password,
                    Environment.MachineName,
                    _state.DeviceFingerprint,
                    _state.WgPublicKey!);
            }

            _state.Username = username;
            _state.EncryptedJwt = ClientSecurityManager.ProtectStringDpapi(res.Token);
            ClientSecurityManager.SaveState(_state);
            _syncingPasswordBoxes = true;
            TxtPassword.Password = "";
            TxtPasswordPlain.Text = "";
            _syncingPasswordBoxes = false;

            await EnterDashboardAsync(res.User.Username);
        }
        catch (Exception ex)
        {
            ClientLog.Write("login.failed", ex);
            ShowLoginError(VpnApiClient.DisplayError(ex));
        }
        finally
        {
            BtnLogin.IsEnabled = true;
            BtnLogin.Content = "登 录";
        }
    }

    private async void ExportLogs_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "导出本地诊断日志（请选择新文件）", Filter = "ZIP 文件|*.zip",
            FileName = $"VPN-diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.zip",
            OverwritePrompt = false
        };
        if (dialog.ShowDialog(this) != true) return;
        try
        {
            ClientLog.Write("diagnostics.export");
            await Task.Run(() => ClientLog.Export(dialog.FileName));
            MessageBox.Show(this, "日志已保存到本机，未上传。", "诊断日志");
        }
        catch (Exception error)
        {
            ClientLog.Write("diagnostics.export.failed", error);
            MessageBox.Show(this, "导出失败，请选择新的文件名并检查目录写入权限。", "诊断日志");
        }
    }

    private void ShowLoginError(string message)
    {
        LoginAlertText.Text = message;
        LoginAlertBanner.Visibility = Visibility.Visible;
    }

    private async Task EnterDashboardAsync(string username)
    {
        ClientLog.Write("session.authenticated");
        TxtUserWelcome.Text = username;
        WelcomePanel.Visibility = Visibility.Collapsed;
        LoginPanel.Visibility = Visibility.Collapsed;
        MainPanel.Visibility = Visibility.Visible;
        RuntimeBanner.Visibility = Visibility.Collapsed;
        SwitchNavTab("home");

        await LoadNodesAndSelectBestAsync();
        if (WireGuardTunnelController.HasPreviousService())
        {
            TxtConnStatus.Text = "检测到上次连接";
            TxtConnSubtitle.Text = "点击重新连接";
        }
        await RefreshEgressStatusAsync();
        _healthTimer.Start();
    }

    private async void BtnLogout_Click(object sender, RoutedEventArgs e)
    {
        if (_isConnecting || _closing) return;
        _healthTimer.Stop();
        if (_tunnel.IsTunnelActive)
        {
            try { await _api.ReportEventAsync("disconnect", _tunnel.ActiveNode?.Id); } catch { }
            if (!await TryStopAsync()) return;
        }
        try { await _api.LogoutAsync(); } catch { }

        _api.JwtToken = null;
        _state.EncryptedJwt = null;
        ClientSecurityManager.SaveState(_state);

        UpdateDisconnectedUi();
        MainPanel.Visibility = Visibility.Collapsed;
        BackToWelcome_Click(sender, e);
    }

    // ==================== 节点加载、测速与当前节点卡片同步 ====================
    private async Task LoadNodesAndSelectBestAsync()
    {
        var preferredId = _tunnel.ActiveNode?.Id ?? _selectedNode?.Id ?? _state.LastSelectedNodeId;
        var received = await _api.GetNodesAsync();
        _nodes = received.Where(n => !n.IsExample).ToList();
        ClientLog.Write("nodes.loaded", detail: $"count={_nodes.Count} filtered={received.Count - _nodes.Count}");

        BtnPingAll.IsEnabled = false;
        BtnPingAll.Content = "测速中...";
        try
        {
            await Task.WhenAll(_nodes.Select(async n =>
            {
                n.MeasuredLatencyMs = await _tunnel.MeasureNodeLatencyAsync(n);
            }));
        }
        finally
        {
            BtnPingAll.IsEnabled = true;
            BtnPingAll.Content = "↻ 一键测速";
        }

        _nodes = _nodes
            .OrderBy(n => n.IsMaintenance ? 1 : 0)
            .ThenBy(n => n.OnlineStatus == "online" ? 0 : 1)
            .ThenBy(n => n.EffectiveLatency ?? 9999)
            .ToList();

        var chosen = _nodes.FirstOrDefault(n => n.Id == preferredId && n.IsAvailable)
                     ?? _nodes.FirstOrDefault(n => n.IsAvailable);

        _suppressSelectionEvent = true;
        LstNodes.ItemsSource = _nodes;
        SetSelectedNode(chosen);
        LstNodes.SelectedItem = chosen;
        _suppressSelectionEvent = false;
    }

    private void SetSelectedNode(ClientNodeItem? node)
    {
        _selectedNode = node;
        foreach (var item in _nodes)
        {
            item.IsSelected = node != null && item.Id == node.Id;
        }

        if (node == null)
        {
            TxtHomeNodeName.Text = "暂无可用节点";
            TxtHomeLatency.Text = "-- ms";
            return;
        }

        _state.LastSelectedNodeId = node.Id;
        ClientSecurityManager.SaveState(_state);

        TxtHomeNodeName.Text = node.Name;
        TxtHomeLatency.Text = node.DisplayLatency;
        TxtHomeLatency.Foreground = node.LatencyBrush;

        HomeFlagBox.Background = node.FlagBackground;
        HomeJapanSun.Visibility = node.JapanCircleVisibility;
        HomeFlagCode.Visibility = node.BadgeCodeVisibility;
        HomeFlagCode.Text = node.FlagShortText;
    }

    private async void BtnRefreshNodes_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            await LoadNodesAndSelectBestAsync();
        }
        catch (ApiException ex)
        {
            await HandleApiSecurityFailureAsync(ex);
        }
        catch (Exception ex)
        {
            ClientLog.Write("nodes.refresh.failed", ex);
            ShowRuntimeBanner($"刷新节点失败：{VpnApiClient.DisplayError(ex)}", isDanger: true);
        }
    }

    // ==================== 中央大圆按钮一键连接/断开 & 服务器列表点击切换 ====================
    private async void BtnPrimaryAction_Click(object sender, RoutedEventArgs e)
    {
        if (_isConnecting) return;

        if (_tunnel.IsTunnelActive)
        {
            await DisconnectByUserAsync();
            return;
        }

        var target = _selectedNode ?? _nodes.FirstOrDefault(n => n.IsAvailable);
        if (target == null)
        {
            ClientLog.Write("connect.no_node", level: "WARN");
            ShowRuntimeBanner("暂无可用线路，请稍后刷新服务器列表。", isDanger: true);
            return;
        }

        await ConnectOrSwitchToNodeAsync(target, isSwitch: false);
    }

    private async void LstNodes_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelectionEvent || _isConnecting) return;
        if (LstNodes.SelectedItem is not ClientNodeItem picked) return;
        if (!picked.IsAvailable)
        {
            _suppressSelectionEvent = true;
            LstNodes.SelectedItem = _selectedNode;
            _suppressSelectionEvent = false;
            ClientLog.Write(picked.IsMaintenance ? "select.maintenance" : "select.offline", level: "WARN");
            ShowRuntimeBanner(picked.UnavailableMessage, isDanger: true);
            return;
        }

        SetSelectedNode(picked);
        SwitchNavTab("home");

        if (_tunnel.IsTunnelActive && _tunnel.ActiveNode?.Id != picked.Id)
        {
            await ConnectOrSwitchToNodeAsync(picked, isSwitch: true);
        }
    }

    private async Task ConnectOrSwitchToNodeAsync(ClientNodeItem targetNode, bool isSwitch)
    {
        if (_closing || _isConnecting) return;
        ClientLog.Write(isSwitch ? "switch.start" : "connect.start",
            detail: _state.RoutingMode == "rule" ? "rule" : "global");
        if (!targetNode.IsAvailable)
        {
            ClientLog.Write(targetNode.IsMaintenance ? "connect.maintenance" : "connect.unavailable", level: "WARN");
            ShowRuntimeBanner(targetNode.UnavailableMessage, isDanger: true);
            return;
        }

        _isConnecting = true;
        BtnPrimaryAction.IsEnabled = false;
        TxtConnStatus.Text = isSwitch ? "正在切换..." : "正在连接...";
        TxtConnSubtitle.Text = targetNode.Name;

        try
        {
            if (!App.IsAdministrator())
            {
                // Only an explicit connection request may launch an elevated instance.
                if (_checkingHealth) return;
                var launch = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = Environment.ProcessPath ?? throw new InvalidOperationException("找不到客户端程序"),
                    WorkingDirectory = AppContext.BaseDirectory,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                launch.ArgumentList.Add(App.ResumeFlag);
                launch.ArgumentList.Add(targetNode.Id);
                try
                {
                    ClientLog.Write("elevation.request");
                    using var next = System.Diagnostics.Process.Start(launch)
                        ?? throw new InvalidOperationException("无法启动授权窗口");
                    _handoff = true;
                    Application.Current.Shutdown();
                }
                catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 1223)
                {
                    ClientLog.Write("elevation.cancelled", ex, level: "WARN");
                    UpdateDisconnectedUi();
                    ShowRuntimeBanner("已取消授权，VPN 未连接。", isDanger: false);
                }
                return;
            }

            var privKey = ClientSecurityManager.UnprotectStringDpapi(_state.EncryptedWgPrivateKey)
                          ?? throw new InvalidOperationException("本地安全密钥读取失败");

            var bundle = await _api.PullNodeConfigAsync(targetNode.Id, isSwitch ? "switch" : "connect");

            if (!_tunnel.IsTunnelActive && WireGuardTunnelController.HasPreviousService())
            {
                if (_checkingHealth || MessageBox.Show(this,
                    "重新连接会先断开上次的岚途连接。是否继续？", "检测到上次连接",
                    MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No) != MessageBoxResult.Yes)
                {
                    TxtConnStatus.Text = "保留上次连接";
                    TxtConnSubtitle.Text = "点击重新连接";
                    return;
                }
                await _tunnel.RemovePreviousServiceAsync();
            }
            await _tunnel.ConnectAsync(
                targetNode,
                bundle,
                privKey,
                _state.BlockUntunneledIpv6,
                _state.RoutingMode);

            SetSelectedNode(targetNode);
            ClientLog.Write(isSwitch ? "switch.connected" : "connect.connected");
            BtnPrimaryAction.Tag = "Connected";
            StatusDot.Fill = new SolidColorBrush(Color.FromRgb(36, 159, 70));
            TxtConnStatus.Text = "已连接";
            TxtConnSubtitle.Text = "点击断开";
            RuntimeBanner.Visibility = Visibility.Collapsed;

            await RefreshEgressStatusAsync();
        }
        catch (ApiException ex)
        {
            await HandleApiSecurityFailureAsync(ex);
        }
        catch (Exception ex)
        {
            UpdateDisconnectedUi();
            ClientLog.Write("connect.failed", ex);
            ShowRuntimeBanner($"连接失败：{VpnApiClient.DisplayError(ex)}", isDanger: true);
        }
        finally
        {
            _isConnecting = false;
            BtnPrimaryAction.IsEnabled = true;
        }
    }

    private async Task DisconnectByUserAsync()
    {
        ClientLog.Write("disconnect.user");
        _isConnecting = true;
        BtnPrimaryAction.IsEnabled = false;
        try
        {
            var prevNodeId = _tunnel.ActiveNode?.Id;
            await _tunnel.DisconnectAsync();
            try { await _api.ReportEventAsync("disconnect", prevNodeId); } catch { }
            UpdateDisconnectedUi();
            await RefreshEgressStatusAsync();
        }
        catch (Exception error)
        {
            ClientLog.Write("disconnect.failed", error);
            ShowRuntimeBanner("连接尚未关闭，请稍后重试。", isDanger: true);
        }
        finally
        {
            _isConnecting = false;
            BtnPrimaryAction.IsEnabled = true;
        }
    }

    private void UpdateDisconnectedUi()
    {
        BtnPrimaryAction.Tag = null;
        StatusDot.Fill = new SolidColorBrush(Color.FromRgb(59, 130, 246));
        TxtConnStatus.Text = "已断开";
        TxtConnSubtitle.Text = "点击连接";
    }

    // ==================== 后台心跳、断线重连与实时撤销拦截 ====================
    private async void HealthTimer_Tick(object? sender, EventArgs e)
    {
        if (_isConnecting || _checkingHealth || _closing) return;
        if (!_tunnel.IsTunnelActive || _tunnel.ActiveNode == null) return;
        _checkingHealth = true;
        try { await CheckTunnelHealthAsync(_tunnel.ActiveNode); }
        finally { _checkingHealth = false; }
    }

    private async Task<bool> TryStopAsync()
    {
        try
        {
            await _tunnel.DisconnectAsync();
            return true;
        }
        catch (Exception error)
        {
            ClientLog.Write("tunnel.stop.failed", error);
            _healthTimer.Stop();
            ShowRuntimeBanner("连接尚未关闭，请点击断开重试。", isDanger: true);
            return false;
        }
    }

    private async Task CheckTunnelHealthAsync(ClientNodeItem node)
    {
        if (!WireGuardTunnelController.AdapterUp())
        {
            ClientLog.Write("adapter.down", level: "WARN");
            if (!await TryStopAsync()) return;
            UpdateDisconnectedUi();
            if (_state.AutoReconnect && !_installing)
            {
                ClientLog.Write("reconnect.start");
                await ConnectOrSwitchToNodeAsync(node, isSwitch: false);
                return;
            }
            ShowRuntimeBanner("WireGuard 虚拟网卡已停止，请重新连接。", isDanger: true);
            return;
        }

        try
        {
            await _api.ReportEventAsync("heartbeat", node.Id);
            ClientLog.Write("heartbeat.ok");
        }
        catch (ApiException ex) when (ex.ErrorCode is "DEVICE_REVOKED" or "USER_DISABLED" or "USER_SESSION_RESET")
        {
            await HandleApiSecurityFailureAsync(ex);
        }
        catch (Exception error)
        {
            ClientLog.Write("heartbeat.retry", error, level: "WARN");
            // A failed HTTPS heartbeat alone is not evidence of a failed WireGuard adapter.
            if (!_isConnecting && _tunnel.ActiveNode == node)
                ShowRuntimeBanner("服务心跳暂时失败，正在重试。", isDanger: false, autoHideSeconds: 3);
        }
    }

    private async Task HandleApiSecurityFailureAsync(ApiException ex)
    {
        ClientLog.Write("session.api_error", ex);
        if (ex.ErrorCode is "DEVICE_REVOKED" or "USER_DISABLED" or "USER_SESSION_RESET")
        {
            _healthTimer.Stop();
            if (!await TryStopAsync()) return;
            UpdateDisconnectedUi();

            _api.JwtToken = null;
            _state.EncryptedJwt = null;
            ClientSecurityManager.SaveState(_state);

            MainPanel.Visibility = Visibility.Collapsed;
            LoginPanel.Visibility = Visibility.Visible;
            ShowLoginError(VpnApiClient.DisplayError(ex));
        }
        else
        {
            ShowRuntimeBanner(VpnApiClient.DisplayError(ex), isDanger: true);
        }
    }

    private async Task RefreshEgressStatusAsync()
    {
        var report = await _tunnel.DetectEgressAndIpv6LeakAsync(_api, _state.BlockUntunneledIpv6);
        ClientLog.Write("network.egress", detail: $"ipv4={System.Net.IPAddress.TryParse(report.PublicIpv4, out _)} ipv6Leak={report.Ipv6LeakDetected}");
        TxtIpv6Notice.Text = report.Ipv6Notice;
        TxtIpv6Notice.Foreground = report.Ipv6LeakDetected
            ? new SolidColorBrush(Color.FromRgb(225, 29, 72))
            : new SolidColorBrush(Color.FromRgb(36, 159, 70));

    }

    private async void ShowRuntimeBanner(string text, bool isDanger, int autoHideSeconds = 0)
    {
        TxtRuntimeBanner.Text = text;
        RuntimeBanner.Background = isDanger
            ? new SolidColorBrush(Color.FromRgb(255, 228, 230))
            : new SolidColorBrush(Color.FromRgb(238, 240, 253));
        RuntimeBanner.BorderBrush = isDanger
            ? new SolidColorBrush(Color.FromRgb(253, 164, 175))
            : IndigoBrush;
        TxtRuntimeBanner.Foreground = isDanger
            ? new SolidColorBrush(Color.FromRgb(190, 18, 60))
            : new SolidColorBrush(Color.FromRgb(49, 46, 129));
        RuntimeBanner.Visibility = Visibility.Visible;

        if (autoHideSeconds > 0)
        {
            await Task.Delay(TimeSpan.FromSeconds(autoHideSeconds));
            if (TxtRuntimeBanner.Text == text)
            {
                RuntimeBanner.Visibility = Visibility.Collapsed;
            }
        }
    }

    // ==================== “我的”页偏好设置、密码修改与设备管理 ====================
    private async void Prefs_Clicked(object sender, RoutedEventArgs e)
    {
        _state.AutoReconnect = ChkAutoReconnect.IsChecked ?? true;
        _state.BlockUntunneledIpv6 = ChkIpv6Block.IsChecked ?? true;
        ClientSecurityManager.SaveState(_state);
        await RefreshEgressStatusAsync();
    }

    private void ChkStartup_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            ClientSecurityManager.SetLaunchOnStartup(ChkStartup.IsChecked ?? false);
        }
        catch (Exception ex)
        {
            ClientLog.Write("startup.setting.failed", ex);
            MessageBox.Show($"设置开机自启失败：{VpnApiClient.DisplayError(ex)}", "提示");
        }
    }

    private static (Border Container, Func<string> GetValue) CreatePasswordInputWithEye()
    {
        bool visible = false;
        bool syncing = false;

        var pwdBox = new PasswordBox
        {
            Padding = new Thickness(10, 0, 4, 0),
            VerticalContentAlignment = VerticalAlignment.Center,
            FontSize = 13.5,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0)
        };

        var plainBox = new TextBox
        {
            Padding = new Thickness(10, 0, 4, 0),
            VerticalContentAlignment = VerticalAlignment.Center,
            FontSize = 13.5,
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Visibility = Visibility.Collapsed
        };

        pwdBox.PasswordChanged += (_, _) =>
        {
            if (syncing) return;
            syncing = true;
            plainBox.Text = pwdBox.Password;
            syncing = false;
        };

        plainBox.TextChanged += (_, _) =>
        {
            if (syncing) return;
            syncing = true;
            pwdBox.Password = plainBox.Text;
            syncing = false;
        };

        var eyePath = new System.Windows.Shapes.Path
        {
            Stroke = new SolidColorBrush(Color.FromRgb(124, 130, 150)),
            StrokeThickness = 1.5,
            Fill = Brushes.Transparent,
            Stretch = Stretch.Uniform,
            Width = 17,
            Height = 13,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Data = Geometry.Parse("M 1,7 C 3.5,2.5 7,1 11,1 C 15,1 18.5,2.5 21,7 C 18.5,11.5 15,13 11,13 C 7,13 3.5,11.5 1,7 Z M 11,4 A 3,3 0 1 1 10.99,4 Z")
        };

        var eyeBtn = new Button
        {
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Cursor = Cursors.Hand,
            Focusable = false,
            ToolTip = "显示/隐藏密码",
            Content = eyePath
        };

        eyeBtn.Click += (_, _) =>
        {
            visible = !visible;
            if (visible)
            {
                syncing = true;
                plainBox.Text = pwdBox.Password;
                syncing = false;
                pwdBox.Visibility = Visibility.Collapsed;
                plainBox.Visibility = Visibility.Visible;
                eyePath.Stroke = IndigoBrush;
                eyePath.Data = Geometry.Parse("M 1,7 C 3.5,2.5 7,1 11,1 C 15,1 18.5,2.5 21,7 C 18.5,11.5 15,13 11,13 C 7,13 3.5,11.5 1,7 Z M 11,4 A 3,3 0 1 1 10.99,4 Z M 3,13 L 19,1");
                plainBox.Focus();
                plainBox.CaretIndex = plainBox.Text.Length;
            }
            else
            {
                syncing = true;
                pwdBox.Password = plainBox.Text;
                syncing = false;
                plainBox.Visibility = Visibility.Collapsed;
                pwdBox.Visibility = Visibility.Visible;
                eyePath.Stroke = new SolidColorBrush(Color.FromRgb(124, 130, 150));
                eyePath.Data = Geometry.Parse("M 1,7 C 3.5,2.5 7,1 11,1 C 15,1 18.5,2.5 21,7 C 18.5,11.5 15,13 11,13 C 7,13 3.5,11.5 1,7 Z M 11,4 A 3,3 0 1 1 10.99,4 Z");
                pwdBox.Focus();
            }
        };

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(36) });
        Grid.SetColumn(pwdBox, 0);
        Grid.SetColumn(plainBox, 0);
        Grid.SetColumn(eyeBtn, 1);
        grid.Children.Add(pwdBox);
        grid.Children.Add(plainBox);
        grid.Children.Add(eyeBtn);

        var border = new Border
        {
            Height = 38,
            Background = new SolidColorBrush(Color.FromRgb(248, 248, 252)),
            BorderBrush = new SolidColorBrush(Color.FromRgb(220, 220, 234)),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Child = grid
        };

        return (border, () => visible ? plainBox.Text : pwdBox.Password);
    }

    private void BtnPassword_Click(object sender, RoutedEventArgs e)
    {
        var win = new Window
        {
            Title = "修改登录密码",
            Width = 350,
            Height = 285,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = this,
            Background = Brushes.White,
            Foreground = new SolidColorBrush(Color.FromRgb(28, 30, 38)),
            ResizeMode = ResizeMode.NoResize
        };

        var sp = new StackPanel { Margin = new Thickness(22) };
        sp.Children.Add(new TextBlock { Text = "当前密码", FontSize = 12, Margin = new Thickness(0, 0, 0, 5) });
        var (oldContainer, getOldPwd) = CreatePasswordInputWithEye();
        oldContainer.Margin = new Thickness(0, 0, 0, 12);
        sp.Children.Add(oldContainer);

        sp.Children.Add(new TextBlock { Text = "新密码（至少6位）", FontSize = 12, Margin = new Thickness(0, 0, 0, 5) });
        var (newContainer, getNewPwd) = CreatePasswordInputWithEye();
        newContainer.Margin = new Thickness(0, 0, 0, 18);
        sp.Children.Add(newContainer);

        var btn = new Button
        {
            Content = "保存新密码",
            Height = 38,
            Background = IndigoBrush,
            Foreground = Brushes.White,
            BorderThickness = new Thickness(0),
            Cursor = Cursors.Hand
        };
        btn.Click += async (_, _) =>
        {
            try
            {
                var freshTok = await _api.ChangePasswordAsync(getOldPwd(), getNewPwd());
                _state.EncryptedJwt = ClientSecurityManager.ProtectStringDpapi(freshTok);
                ClientSecurityManager.SaveState(_state);
                MessageBox.Show("密码已更新。", "成功", MessageBoxButton.OK, MessageBoxImage.Information);
                win.Close();
            }
            catch (Exception ex)
            {
                ClientLog.Write("password.change.failed", ex);
                MessageBox.Show(VpnApiClient.DisplayError(ex), "修改失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        };
        sp.Children.Add(btn);
        win.Content = sp;
        win.ShowDialog();
    }

    private async void BtnDevices_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var devices = await _api.GetDevicesAsync();
            var win = new Window
            {
                Title = "已登录设备管理",
                Width = 440,
                Height = 340,
                WindowStartupLocation = WindowStartupLocation.CenterOwner,
                Owner = this,
                Background = Brushes.White,
                Foreground = new SolidColorBrush(Color.FromRgb(28, 30, 38))
            };

            var root = new DockPanel { Margin = new Thickness(18) };
            var lb = new ListBox
            {
                Background = new SolidColorBrush(Color.FromRgb(244, 244, 248)),
                BorderBrush = new SolidColorBrush(Color.FromRgb(230, 230, 240)),
                Margin = new Thickness(0, 0, 0, 12)
            };
            foreach (var d in devices)
            {
                lb.Items.Add($"{d.DeviceName}  ({d.BadgeText})");
            }

            var revokeBtn = new Button
            {
                Content = "下线所选设备",
                Height = 38,
                Background = new SolidColorBrush(Color.FromRgb(225, 29, 72)),
                Foreground = Brushes.White,
                BorderThickness = new Thickness(0),
                Cursor = Cursors.Hand
            };
            revokeBtn.Click += async (_, _) =>
            {
                if (lb.SelectedIndex < 0) return;
                var target = devices[lb.SelectedIndex];
                if (target.IsCurrent)
                {
                    MessageBox.Show("不能移除当前正在使用的电脑。", "提示");
                    return;
                }
                await _api.RevokeDeviceAsync(target.Id);
                MessageBox.Show($"已移除设备 {target.DeviceName}。", "完成");
                win.Close();
            };

            DockPanel.SetDock(revokeBtn, Dock.Bottom);
            root.Children.Add(revokeBtn);
            root.Children.Add(lb);
            win.Content = root;
            win.ShowDialog();
        }
        catch (Exception ex)
        {
            ClientLog.Write("devices.failed", ex);
            MessageBox.Show($"加载设备失败：{VpnApiClient.DisplayError(ex)}", "提示");
        }
    }
}
