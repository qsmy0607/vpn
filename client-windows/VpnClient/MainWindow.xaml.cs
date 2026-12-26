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
    private bool _reconnecting;
    private bool _suppressSelectionEvent;
    private bool _isLoginPasswordVisible;
    private bool _syncingPasswordBoxes;

    private static readonly Brush ActivePillBrush = new SolidColorBrush(Color.FromRgb(194, 203, 248));
    private static readonly Brush IndigoBrush = new SolidColorBrush(Color.FromRgb(76, 95, 213));

    public MainWindow()
    {
        InitializeComponent();
        _state = ClientSecurityManager.LoadState();

        TxtServerUrl.Text = _state.ServerUrl;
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
        ShowRuntimeBanner($"{TxtEgressIp.Text}  |  {TxtIpv6Notice.Text}", isDanger: false, autoHideSeconds: 4);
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
        var savedJwt = ClientSecurityManager.UnprotectStringDpapi(_state.EncryptedJwt);
        if (!string.IsNullOrWhiteSpace(savedJwt))
        {
            _api.BaseUrl = _state.ServerUrl;
            _api.JwtToken = savedJwt;
            try
            {
                await EnterDashboardAsync(_state.Username);
            }
            catch
            {
                _api.JwtToken = null;
                _state.EncryptedJwt = null;
                ClientSecurityManager.SaveState(_state);
            }
        }
    }

    private async void MainWindow_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        _healthTimer.Stop();
        if (_tunnel.IsTunnelActive)
        {
            try { await _api.ReportEventAsync("disconnect", _tunnel.ActiveNode?.Id); } catch { }
            await _tunnel.DisconnectAsync();
        }
    }

    private void BtnServerSetting_Click(object sender, RoutedEventArgs e)
    {
        ServerUrlBox.Visibility = ServerUrlBox.Visibility == Visibility.Visible
            ? Visibility.Collapsed
            : Visibility.Visible;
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

    private async void BtnLogin_Click(object sender, RoutedEventArgs e)
    {
        LoginAlertBanner.Visibility = Visibility.Collapsed;
        var serverUrl = TxtServerUrl.Text.Trim();
        var username = TxtUsername.Text.Trim();
        var password = _isLoginPasswordVisible ? TxtPasswordPlain.Text : TxtPassword.Password;

        if (!serverUrl.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            ShowLoginError("服务器地址必须使用 HTTPS 协议");
            ServerUrlBox.Visibility = Visibility.Visible;
            return;
        }
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
        {
            ShowLoginError("请输入账号和密码");
            return;
        }

        BtnLogin.IsEnabled = false;
        BtnLogin.Content = "登录中...";

        try
        {
            _api.BaseUrl = serverUrl;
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

            _state.ServerUrl = serverUrl;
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
            ShowLoginError(ex.Message);
        }
        finally
        {
            BtnLogin.IsEnabled = true;
            BtnLogin.Content = "登 录";
        }
    }

    private void ShowLoginError(string message)
    {
        LoginAlertText.Text = message;
        LoginAlertBanner.Visibility = Visibility.Visible;
    }

    private async Task EnterDashboardAsync(string username)
    {
        TxtUserWelcome.Text = username;
        LoginPanel.Visibility = Visibility.Collapsed;
        MainPanel.Visibility = Visibility.Visible;
        RuntimeBanner.Visibility = Visibility.Collapsed;
        SwitchNavTab("home");

        await LoadNodesAndSelectBestAsync();
        await RefreshEgressStatusAsync();
        _healthTimer.Start();
    }

    private async void BtnLogout_Click(object sender, RoutedEventArgs e)
    {
        _healthTimer.Stop();
        if (_tunnel.IsTunnelActive)
        {
            try { await _api.ReportEventAsync("disconnect", _tunnel.ActiveNode?.Id); } catch { }
            await _tunnel.DisconnectAsync();
        }
        try { await _api.LogoutAsync(); } catch { }

        _api.JwtToken = null;
        _state.EncryptedJwt = null;
        ClientSecurityManager.SaveState(_state);

        UpdateDisconnectedUi();
        MainPanel.Visibility = Visibility.Collapsed;
        LoginPanel.Visibility = Visibility.Visible;
    }

    // ==================== 节点加载、测速与当前节点卡片同步 ====================
    private async Task LoadNodesAndSelectBestAsync()
    {
        var preferredId = _tunnel.ActiveNode?.Id ?? _selectedNode?.Id ?? _state.LastSelectedNodeId;
        _nodes = await _api.GetNodesAsync();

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

        var chosen = (preferredId != null ? _nodes.FirstOrDefault(n => n.Id == preferredId && !n.IsMaintenance) : null)
                     ?? _nodes.FirstOrDefault(n => !n.IsMaintenance)
                     ?? _nodes.FirstOrDefault();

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
            ShowRuntimeBanner($"刷新节点失败：{ex.Message}", isDanger: true);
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

        var target = _selectedNode ?? _nodes.FirstOrDefault(n => !n.IsMaintenance);
        if (target == null)
        {
            ShowRuntimeBanner("当前暂无可用服务器节点", isDanger: true);
            return;
        }

        await ConnectOrSwitchToNodeAsync(target, isSwitch: false);
    }

    private async void LstNodes_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressSelectionEvent || _isConnecting) return;
        if (LstNodes.SelectedItem is not ClientNodeItem picked) return;

        SetSelectedNode(picked);
        SwitchNavTab("home");

        if (_tunnel.IsTunnelActive && _tunnel.ActiveNode?.Id != picked.Id)
        {
            await ConnectOrSwitchToNodeAsync(picked, isSwitch: true);
        }
    }

    private async Task ConnectOrSwitchToNodeAsync(ClientNodeItem targetNode, bool isSwitch)
    {
        if (targetNode.IsMaintenance)
        {
            ShowRuntimeBanner($"节点 [{targetNode.Name}] 正在维护中，请选择其他线路", isDanger: true);
            return;
        }

        _isConnecting = true;
        BtnPrimaryAction.IsEnabled = false;
        TxtConnStatus.Text = isSwitch ? "正在切换..." : "正在连接...";
        TxtConnSubtitle.Text = targetNode.Name;

        try
        {
            var privKey = ClientSecurityManager.UnprotectStringDpapi(_state.EncryptedWgPrivateKey)
                          ?? throw new InvalidOperationException("本地安全密钥读取失败");

            var bundle = await _api.PullNodeConfigAsync(targetNode.Id, isSwitch ? "switch" : "connect");

            await _tunnel.ConnectAsync(
                targetNode,
                bundle,
                privKey,
                _state.BlockUntunneledIpv6,
                _state.RoutingMode);

            SetSelectedNode(targetNode);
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
            ShowRuntimeBanner($"连接失败：{ex.Message}", isDanger: true);
        }
        finally
        {
            _isConnecting = false;
            BtnPrimaryAction.IsEnabled = true;
        }
    }

    private async Task DisconnectByUserAsync()
    {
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
        if (_isConnecting || _reconnecting) return;
        if (!_tunnel.IsTunnelActive || _tunnel.ActiveNode == null) return;

        try
        {
            await _api.ReportEventAsync("heartbeat", _tunnel.ActiveNode.Id);
        }
        catch (ApiException ex) when (ex.ErrorCode is "DEVICE_REVOKED" or "USER_DISABLED" or "USER_SESSION_RESET")
        {
            await HandleApiSecurityFailureAsync(ex);
        }
        catch
        {
            if (_state.AutoReconnect)
            {
                _reconnecting = true;
                ShowRuntimeBanner("连接中断，正在自动重连...", isDanger: false);
                try
                {
                    var nodeToReconnect = _tunnel.ActiveNode;
                    if (nodeToReconnect != null)
                    {
                        await ConnectOrSwitchToNodeAsync(nodeToReconnect, isSwitch: false);
                    }
                }
                finally
                {
                    _reconnecting = false;
                }
            }
        }
    }

    private async Task HandleApiSecurityFailureAsync(ApiException ex)
    {
        if (ex.ErrorCode is "DEVICE_REVOKED" or "USER_DISABLED" or "USER_SESSION_RESET")
        {
            _healthTimer.Stop();
            await _tunnel.DisconnectAsync();
            UpdateDisconnectedUi();

            _api.JwtToken = null;
            _state.EncryptedJwt = null;
            ClientSecurityManager.SaveState(_state);

            MainPanel.Visibility = Visibility.Collapsed;
            LoginPanel.Visibility = Visibility.Visible;
            ShowLoginError(ex.Message);
        }
        else
        {
            ShowRuntimeBanner(ex.Message, isDanger: true);
        }
    }

    private async Task RefreshEgressStatusAsync()
    {
        var report = await _tunnel.DetectEgressAndIpv6LeakAsync(_api, _state.BlockUntunneledIpv6);
        TxtEgressIp.Text = $"当前出口 IP: {report.PublicIpv4}";
        TxtIpv6Notice.Text = report.Ipv6Notice;
        TxtIpv6Notice.Foreground = report.Ipv6LeakDetected
            ? new SolidColorBrush(Color.FromRgb(225, 29, 72))
            : new SolidColorBrush(Color.FromRgb(36, 159, 70));

        if (_tunnel.IsTunnelActive)
        {
            TxtConnSubtitle.Text = $"点击断开 · 出口 {report.PublicIpv4}";
        }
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
            MessageBox.Show($"设置开机自启失败：{ex.Message}", "提示");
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
                MessageBox.Show(ex.Message, "修改失败", MessageBoxButton.OK, MessageBoxImage.Error);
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
            MessageBox.Show($"加载设备失败：{ex.Message}", "提示");
        }
    }
}
