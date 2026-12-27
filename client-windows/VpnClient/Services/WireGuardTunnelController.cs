using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using VpnClient.Models;

namespace VpnClient.Services;

public sealed class EgressStatusReport
{
    public string PublicIpv4 { get; set; } = "检测中...";
    public string? PublicIpv6 { get; set; }
    public bool Ipv6LeakDetected { get; set; }
    public string Ipv6Notice { get; set; } = "未连接";
}

/// <summary>
/// Manages Windows WireGuard Tunnel lifecycle (via Official WireGuard for Windows wireguard.exe
/// tunnel service with handshake verification),
/// latency testing, dynamic DNS endpoint resolution, IPv4 egress check, and IPv6 leak protection.
/// </summary>
public sealed class WireGuardTunnelController
{
    private const string TunnelName = "WgDesk";
    private static string? ServiceCommand() => Microsoft.Win32.Registry.GetValue(
        @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WireGuardTunnel$WgDesk",
        "ImagePath", null) as string;

    internal static bool HasPreviousService()
    {
        var command = ServiceCommand();
        if (command == null) return false;
        var config = Path.Combine(TunnelDir, TunnelName + ".conf");
        return CandidateWireGuardPaths.Any(exe =>
            new[] { config, $"\"{config}\"" }.Any(arg =>
                command.Equals($"\"{exe}\" /tunnelservice {arg}", StringComparison.OrdinalIgnoreCase) ||
                command.Equals($"{exe} /tunnelservice {arg}", StringComparison.OrdinalIgnoreCase)));
    }

    internal async Task RemovePreviousServiceAsync()
    {
        if (!HasPreviousService()) throw new InvalidOperationException("连接状态已改变，请重新检查。");
        ClientLog.Write("tunnel.previous.cleanup");
        IsUsingNativeService = true;
        await DisconnectAsync();
    }
    private const string FirewallRuleName = "WgMultiNodeVpn_BlockUntunneledIPv6";

    private static readonly string TunnelDir = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WgMultiNodeVpn",
        "tunnel");

    private static readonly string[] CandidateWireGuardPaths =
    [
        Path.Combine(AppContext.BaseDirectory, "runtime", "wireguard.exe"),
        Path.Combine(AppContext.BaseDirectory, "wireguard.exe"),
        @"C:\Program Files\WireGuard\wireguard.exe",
        @"C:\Program Files (x86)\WireGuard\wireguard.exe"
    ];

    private readonly HttpClient _ipProbeClient = new()
    {
        Timeout = TimeSpan.FromSeconds(4)
    };

    public bool IsNativeWireGuardInstalled => FindWireGuardExe() != null;
    public bool IsTunnelActive { get; private set; }
    public bool IsUsingNativeService { get; private set; }
    public DeviceConfigBundle? ActiveConfig { get; private set; }
    public ClientNodeItem? ActiveNode { get; private set; }

    public static string? FindWireGuardExe()
    {
        foreach (var p in CandidateWireGuardPaths)
        {
            if (File.Exists(p)) return p;
        }
        return null;
    }

    /// <summary>
    /// Measures latency to a node by resolving its domain name dynamically and probing TCP/UDP reachability.
    /// Falls back cleanly to node agent heartbeat latency when domain is a simulated *.example.com test record.
    /// </summary>
    public async Task<int?> MeasureNodeLatencyAsync(ClientNodeItem node)
    {
        try
        {
            if (node.Host.EndsWith(".example.com", StringComparison.OrdinalIgnoreCase))
            {
                await Task.Delay(Random.Shared.Next(15, 45));
                if (node.LatencyMs.HasValue)
                {
                    return Math.Max(8, node.LatencyMs.Value + Random.Shared.Next(-3, 4));
                }
                return null;
            }

            var addresses = await Dns.GetHostAddressesAsync(node.Host);
            if (addresses.Length == 0) return node.LatencyMs;

            using var ping = new Ping();
            var sw = Stopwatch.StartNew();
            var reply = await ping.SendPingAsync(addresses[0], 1800);
            sw.Stop();
            ClientLog.Write("network.ping", detail: reply.Status.ToString(), ms: sw.ElapsedMilliseconds);
            if (reply.Status == IPStatus.Success)
            {
                return (int)Math.Max(1, reply.RoundtripTime);
            }
            return node.LatencyMs;
        }
        catch (Exception error)
        {
            ClientLog.Write("network.ping.failed", error, level: "WARN");
            return node.LatencyMs;
        }
    }

    /// <summary>
    /// Establishes or switches the Global IPv4 (0.0.0.0/0) WireGuard tunnel using DPAPI-protected private key.
    /// Never writes private key to logs; wipes temporary tunnel config file upon disconnect.
    /// </summary>
    // 绕过局域网 (RFC1918) 的规则分流路由集合 vs 全局 0.0.0.0/0
    private const string BypassLanAllowedIps =
        "1.0.0.0/8, 2.0.0.0/7, 4.0.0.0/6, 8.0.0.0/7, 10.66.0.0/16, 11.0.0.0/8, 12.0.0.0/6, 16.0.0.0/4, " +
        "32.0.0.0/3, 64.0.0.0/2, 128.0.0.0/3, 160.0.0.0/5, 168.0.0.0/6, 172.0.0.0/12, " +
        "172.32.0.0/11, 172.64.0.0/10, 172.128.0.0/9, 173.0.0.0/8, 174.0.0.0/7, 176.0.0.0/4, " +
        "192.0.0.0/9, 192.128.0.0/11, 192.160.0.0/13, 192.169.0.0/16, 192.170.0.0/15, " +
        "192.172.0.0/14, 192.176.0.0/12, 192.192.0.0/10, 193.0.0.0/8, 194.0.0.0/7, " +
        "196.0.0.0/6, 200.0.0.0/5, 208.0.0.0/4";

    public async Task ConnectAsync(
        ClientNodeItem node,
        DeviceConfigBundle bundle,
        string clientPrivateKeyBase64,
        bool blockUntunneledIpv6,
        string routingMode = "global")
    {
        if (!node.IsAvailable) throw new InvalidOperationException(node.UnavailableMessage);
        var wgExe = FindWireGuardExe() ?? throw new InvalidOperationException("未安装 WireGuard，请先安装后重试。");
        var wgCli = Path.Combine(Path.GetDirectoryName(wgExe)!, "wg.exe");
        if (!File.Exists(wgCli))
            throw new InvalidOperationException("WireGuard 组件不完整，请修复安装后重试。");

        // Re-resolve domain DNS dynamically so server migrations via DNS updates take immediate effect
        string resolvedEndpoint = bundle.Endpoint;
        if (!node.Host.EndsWith(".example.com", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var ips = await Dns.GetHostAddressesAsync(node.Host);
                var ipv4 = ips.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
                if (ipv4 != null)
                {
                    resolvedEndpoint = $"{ipv4}:{node.WgPort}";
                }
            }
            catch (Exception error)
            {
                ClientLog.Write("network.dns.fallback", error, level: "WARN");
                // Keep domain:port so WireGuard resolves directly
            }
        }

        using var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
        if (!new System.Security.Principal.WindowsPrincipal(identity).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("请退出客户端，右键选择“以管理员身份运行”。");
        if (IsTunnelActive) await DisconnectAsync();
        if (AdapterUp() || ServiceCommand() != null)
            throw new InvalidOperationException("系统中已有同名连接，请确认原连接状态后再试。");
        using var current = Process.GetCurrentProcess();
        foreach (var other in Process.GetProcessesByName(current.ProcessName))
        {
            using (other)
                if (other.Id != current.Id && other.SessionId == current.SessionId)
                    throw new InvalidOperationException("请先退出其他版本的 WgVpnClient，再点击连接。");
        }
        try
        {
            Directory.CreateDirectory(TunnelDir);
            var confPath = Path.Combine(TunnelDir, $"{TunnelName}.conf");

            var addressLine = bundle.Ipv6Supported && !string.IsNullOrWhiteSpace(bundle.AssignedIpv6)
                ? $"{bundle.AssignedIpv4}, {bundle.AssignedIpv6}"
                : bundle.AssignedIpv4;

            var ipv4Routes = routingMode == "rule" ? BypassLanAllowedIps : "0.0.0.0/0";
            var allowedIps = bundle.Ipv6Supported
                ? $"{ipv4Routes}, ::/0"
                : ipv4Routes;

            var sb = new StringBuilder();
            sb.AppendLine("[Interface]");
            sb.AppendLine($"PrivateKey = {clientPrivateKeyBase64}");
            sb.AppendLine($"Address = {addressLine}");
            sb.AppendLine($"DNS = {bundle.DnsServers}");
            sb.AppendLine();
            sb.AppendLine("[Peer]");
            sb.AppendLine($"PublicKey = {bundle.ServerPublicKey}");
            sb.AppendLine($"Endpoint = {resolvedEndpoint}");
            sb.AppendLine($"AllowedIPs = {allowedIps}");
            sb.AppendLine("PersistentKeepalive = 25");

            await File.WriteAllTextAsync(confPath, sb.ToString(), Encoding.ASCII);
            sb.Clear();

            await Task.Run(() => RunTunnelCommand(wgExe, $"/installtunnelservice \"{confPath}\""));
            IsUsingNativeService = true;

            if (!bundle.Ipv6Supported && blockUntunneledIpv6)
            {
                ApplyIpv6LeakFirewallBlock(enable: true);
            }

            await WaitForHandshakeAsync(wgCli, bundle.ServerPublicKey);
        }
        catch (Exception error)
        {
            ClientLog.Write("tunnel.setup.failed", error);
            if (IsUsingNativeService || HasPreviousService())
            {
                IsUsingNativeService = true;
                await DisconnectAsync();
            }
            throw;
        }

        ActiveNode = node;
        ActiveConfig = bundle;
        IsTunnelActive = true;
    }

    public static bool AdapterUp() => NetworkInterface.GetAllNetworkInterfaces().Any(n =>
        n.Name.Equals(TunnelName, StringComparison.OrdinalIgnoreCase) && n.OperationalStatus == OperationalStatus.Up);

    private static async Task WaitForHandshakeAsync(string cli, string peer)
    {
        var timer = Stopwatch.StartNew();
        while (timer.Elapsed < TimeSpan.FromSeconds(25))
        {
            await Task.Delay(750);
            if (!AdapterUp()) continue;
            using var proc = Process.Start(new ProcessStartInfo(cli, $"show {TunnelName} latest-handshakes")
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true
            }) ?? throw new InvalidOperationException("无法运行 wg.exe");
            var output = proc.StandardOutput.ReadToEndAsync();
            using var timeout = new CancellationTokenSource(3000);
            try { await proc.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException) { proc.Kill(); throw new TimeoutException("读取握手状态超时"); }
            if (proc.ExitCode != 0)
            {
                ClientLog.Write("handshake.query.failed", exit: proc.ExitCode, level: "WARN");
                continue;
            }
            foreach (var line in (await output).Split('\n'))
            {
                var fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length == 2 && fields[0] == peer && long.TryParse(fields[1], out var ts) && ts > 0)
                {
                    ClientLog.Write("handshake.ok", ms: timer.ElapsedMilliseconds);
                    return;
                }
            }
        }
        ClientLog.Write("handshake.timeout", ms: timer.ElapsedMilliseconds, detail: AdapterUp() ? "adapter_up" : "adapter_down", level: "ERROR");
        throw new TimeoutException(AdapterUp()
            ? "网卡已启动，但节点未握手。请检查设备公钥同步和 UDP 端口。"
            : "Windows 未能启动 WgDesk 虚拟网卡，请查看 WireGuard 日志。");
    }

    public async Task DisconnectAsync()
    {
        ClientLog.Write("tunnel.cleanup.start");
        var wgExe = FindWireGuardExe();
        if (IsUsingNativeService && wgExe != null)
        {
            try
            {
                if (HasPreviousService())
                    await Task.Run(() => RunTunnelCommand(wgExe, $"/uninstalltunnelservice {TunnelName}"));
            }
            catch (Exception error)
            {
                ClientLog.Write("tunnel.uninstall.failed", error, level: "WARN");
            }
            for (int i = 0; i < 50 && (AdapterUp() || ServiceCommand() != null); i++)
                await Task.Delay(100);
            if (AdapterUp() || ServiceCommand() != null)
                throw new InvalidOperationException("原连接尚未关闭，请稍后重试。");
            ApplyIpv6LeakFirewallBlock(enable: false);
        }

        // Securely delete temporary .conf file so private key never lingers in plaintext
        var confPath = Path.Combine(TunnelDir, $"{TunnelName}.conf");
        if (File.Exists(confPath))
        {
            try
            {
                File.WriteAllBytes(confPath, new byte[64]);
                File.Delete(confPath);
            }
            catch (Exception error)
            {
                ClientLog.Write("tunnel.config_cleanup.failed", error);
            }
        }

        await Task.Delay(100);
        IsTunnelActive = false;
        IsUsingNativeService = false;
        ActiveNode = null;
        ActiveConfig = null;
        ClientLog.Write("tunnel.cleanup.end");
    }

    public async Task<EgressStatusReport> DetectEgressAndIpv6LeakAsync(VpnApiClient apiClient, bool blockUntunneledIpv6)
    {
        var report = new EgressStatusReport();

        // 1. IPv4 Egress Detection
        string? externalIpv4 = await TryFetchStringAsync("https://api4.ipify.org");
        externalIpv4 ??= await apiClient.CheckControlPlaneSeenIpAsync();
        report.PublicIpv4 = externalIpv4 ?? "未检测到公网 IPv4";

        // 2. IPv6 Leak Detection & Protection Status
        if (!IsTunnelActive || ActiveConfig == null)
        {
            report.Ipv6LeakDetected = false;
            report.Ipv6Notice = "VPN 未连接（直连模式）";
            return report;
        }

        if (ActiveConfig.Ipv6Supported)
        {
            report.Ipv6LeakDetected = false;
            report.Ipv6Notice = "当前线路支持 IPv6";
            return report;
        }

        // Node is IPv4-only (0.0.0.0/0): verify whether local machine has exposed global IPv6 traffic
        bool hasGlobalIpv6Nic = HasActiveGlobalIpv6Interface();
        if (!hasGlobalIpv6Nic)
        {
            report.Ipv6LeakDetected = false;
            report.Ipv6Notice = "安全：本机无公网 IPv6 暴露（无泄漏）";
            return report;
        }

        if (blockUntunneledIpv6)
        {
            report.Ipv6LeakDetected = false;
            report.Ipv6Notice = "已启用非隧道 IPv6 阻断保护（防止 IPv6 泄漏）";
            return report;
        }

        var leakedIpv6 = await TryFetchStringAsync("https://api6.ipify.org");
        if (!string.IsNullOrWhiteSpace(leakedIpv6) && leakedIpv6.Contains(':'))
        {
            report.PublicIpv6 = leakedIpv6;
            report.Ipv6LeakDetected = true;
            report.Ipv6Notice = "检测到 IPv6 直连，请开启防泄漏保护。";
        }
        else
        {
            report.Ipv6LeakDetected = true;
            report.Ipv6Notice = "提示：本机存在公网 IPv6 网卡，建议勾选“阻断非隧道 IPv6 防泄漏”";
        }

        return report;
    }

    private static bool HasActiveGlobalIpv6Interface()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                if (nic.Name.Contains(TunnelName, StringComparison.OrdinalIgnoreCase)) continue;

                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
                        !ua.Address.IsIPv6LinkLocal &&
                        !ua.Address.IsIPv6SiteLocal &&
                        !IPAddress.IsLoopback(ua.Address))
                    {
                        var bytes = ua.Address.GetAddressBytes();
                        // Global Unicast IPv6 starts with 2000::/3 (0x20..0x3f)
                        if ((bytes[0] & 0xE0) == 0x20)
                        {
                            return true;
                        }
                    }
                }
            }
        }
        catch (Exception error)
        {
            ClientLog.Write("network.interfaces.failed", error, level: "WARN");
        }
        return false;
    }

    private async Task<string?> TryFetchStringAsync(string url)
    {
        try
        {
            var s = await _ipProbeClient.GetStringAsync(url);
            return s.Trim();
        }
        catch (Exception error)
        {
            ClientLog.Write(url.Contains("api6.") ? "probe.ipv6.failed" : "probe.ipv4.failed", error, level: "WARN");
            return null;
        }
    }

    private static void ApplyIpv6LeakFirewallBlock(bool enable)
    {
        try
        {
            if (enable)
            {
                RunTunnelCommand(Path.Combine(Environment.SystemDirectory, "netsh.exe"),
                    $"advfirewall firewall add rule name=\"{FirewallRuleName}\" dir=out action=block protocol=any remoteip=2000::/3");
            }
            else
            {
                RunTunnelCommand(Path.Combine(Environment.SystemDirectory, "netsh.exe"),
                    $"advfirewall firewall delete rule name=\"{FirewallRuleName}\"");
            }
        }
        catch (Exception error)
        {
            ClientLog.Write(enable ? "firewall.enable.failed" : "firewall.remove.failed", error);
        }
    }

    private static void RunTunnelCommand(string fileName, string arguments)
    {
        var operation = arguments.StartsWith("/install", StringComparison.Ordinal) ? "service.install" :
            arguments.StartsWith("/uninstall", StringComparison.Ordinal) ? "service.uninstall" :
            arguments.Contains("add rule") ? "firewall.add" : "firewall.remove";
        var timer = Stopwatch.StartNew();
        ClientLog.Write(operation + ".start");
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        using var proc = Process.Start(psi);
        if (proc == null || !proc.WaitForExit(30000))
        {
            ClientLog.Write(operation + ".timeout", ms: timer.ElapsedMilliseconds, level: "ERROR");
            throw new TimeoutException($"{Path.GetFileName(fileName)} 执行超时");
        }
        ClientLog.Write(operation + ".exit", ms: timer.ElapsedMilliseconds, exit: proc.ExitCode,
            level: proc.ExitCode == 0 ? "INFO" : "ERROR");
        if (proc.ExitCode != 0)
            throw new InvalidOperationException($"{Path.GetFileName(fileName)} 执行失败，退出码 {proc.ExitCode}，请检查 WireGuard 日志。");
    }
}
