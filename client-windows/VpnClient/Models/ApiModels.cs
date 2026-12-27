using System.ComponentModel;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Media;

namespace VpnClient.Models;

public sealed class LoginResponse
{
    [JsonPropertyName("token")] public string Token { get; set; } = "";
    [JsonPropertyName("user")] public UserSummary User { get; set; } = new();
    [JsonPropertyName("device")] public DeviceSummary Device { get; set; } = new();
}

public sealed class UserSummary
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("username")] public string Username { get; set; } = "";
    [JsonPropertyName("displayName")] public string DisplayName { get; set; } = "";
}

public sealed class DeviceSummary
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("deviceName")] public string DeviceName { get; set; } = "";
    [JsonPropertyName("assignedIpv4")] public string AssignedIpv4 { get; set; } = "";
    [JsonPropertyName("assignedIpv6")] public string? AssignedIpv6 { get; set; }
    [JsonPropertyName("wgPublicKey")] public string WgPublicKey { get; set; } = "";
}

public sealed class ClientNodeItem : INotifyPropertyChanged
{
    [JsonIgnore] public bool IsExample => Host.TrimEnd('.').EndsWith(".example.com", StringComparison.OrdinalIgnoreCase);
    [JsonIgnore] public bool IsAvailable => !IsExample && !IsMaintenance && OnlineStatus == "online";
    [JsonIgnore] public string UnavailableMessage => IsMaintenance
        ? "该线路正在维护，请选择其他线路。"
        : "该线路暂时不可用，请选择其他线路。";
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("name")] public string Name { get; set; } = "";
    [JsonPropertyName("region")] public string Region { get; set; } = "";
    [JsonPropertyName("host")] public string Host { get; set; } = "";
    [JsonPropertyName("wgPort")] public int WgPort { get; set; }
    [JsonPropertyName("endpoint")] public string Endpoint { get; set; } = "";
    [JsonPropertyName("serverPublicKey")] public string ServerPublicKey { get; set; } = "";
    [JsonPropertyName("onlineStatus")] public string OnlineStatus { get; set; } = "offline";
    [JsonPropertyName("latencyMs")] public int? LatencyMs { get; set; }
    [JsonPropertyName("currentLoad")] public int CurrentLoad { get; set; }
    [JsonPropertyName("isMaintenance")] public bool IsMaintenance { get; set; }
    [JsonPropertyName("ipv6Supported")] public bool Ipv6Supported { get; set; }
    [JsonPropertyName("egressIpv4")] public string? EgressIpv4 { get; set; }

    private int? _measuredLatencyMs;
    public int? MeasuredLatencyMs
    {
        get => _measuredLatencyMs;
        set
        {
            _measuredLatencyMs = value;
            OnPropertyChanged(nameof(MeasuredLatencyMs));
            OnPropertyChanged(nameof(DisplayLatency));
            OnPropertyChanged(nameof(LatencyBrush));
        }
    }

    private bool _isSelected;
    public bool IsSelected
    {
        get => _isSelected;
        set
        {
            _isSelected = value;
            OnPropertyChanged(nameof(IsSelected));
            OnPropertyChanged(nameof(CardBorderBrush));
            OnPropertyChanged(nameof(CardBackgroundBrush));
        }
    }

    public int? EffectiveLatency => MeasuredLatencyMs ?? LatencyMs;

    public string DisplayLatency =>
        IsMaintenance ? "维护中"
        : !IsAvailable ? "暂不可用"
        : EffectiveLatency.HasValue ? $"{EffectiveLatency.Value} ms"
        : "-- ms";

    public Brush LatencyBrush =>
        !IsAvailable ? new SolidColorBrush(Color.FromRgb(217, 119, 6))
        : (EffectiveLatency ?? 0) > 250 ? new SolidColorBrush(Color.FromRgb(217, 119, 6))
        : new SolidColorBrush(Color.FromRgb(36, 159, 70));

    public Brush CardBorderBrush =>
        IsSelected
            ? new SolidColorBrush(Color.FromRgb(76, 95, 213))
            : new SolidColorBrush(Color.FromRgb(230, 230, 240));

    public Brush CardBackgroundBrush =>
        IsSelected
            ? new SolidColorBrush(Color.FromRgb(238, 240, 253))
            : new SolidColorBrush(Color.FromRgb(244, 244, 248));

    public string SubMetaText =>
        IsMaintenance ? "正在维护" : !IsAvailable ? "已离线" : $"在线 · 负载 {CurrentLoad}%";

    // Crisp vector flag rendering helpers (avoids missing Windows flag emoji)
    public Visibility JapanCircleVisibility =>
        Region.Contains("日本") ? Visibility.Visible : Visibility.Collapsed;

    public Visibility BadgeCodeVisibility =>
        Region.Contains("日本") ? Visibility.Collapsed : Visibility.Visible;

    public Brush FlagBackground => Region switch
    {
        var r when r.Contains("日本") => Brushes.White,
        var r when r.Contains("香港") => new SolidColorBrush(Color.FromRgb(222, 41, 16)),
        var r when r.Contains("新加坡") => new SolidColorBrush(Color.FromRgb(239, 51, 64)),
        var r when r.Contains("美国") => new SolidColorBrush(Color.FromRgb(29, 78, 216)),
        var r when r.Contains("欧洲") => new SolidColorBrush(Color.FromRgb(0, 51, 153)),
        _ => new SolidColorBrush(Color.FromRgb(76, 95, 213))
    };

    public string FlagShortText => Region switch
    {
        var r when r.Contains("香港") => "HK",
        var r when r.Contains("新加坡") => "SG",
        var r when r.Contains("美国") => "US",
        var r when r.Contains("欧洲") => "EU",
        _ => Region.Length >= 2 ? Region[..2] : Region
    };

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnPropertyChanged(string name) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}

public sealed class DeviceConfigBundle
{
    [JsonPropertyName("deviceId")] public string DeviceId { get; set; } = "";
    [JsonPropertyName("nodeId")] public string NodeId { get; set; } = "";
    [JsonPropertyName("nodeName")] public string NodeName { get; set; } = "";
    [JsonPropertyName("region")] public string Region { get; set; } = "";
    [JsonPropertyName("endpoint")] public string Endpoint { get; set; } = "";
    [JsonPropertyName("assignedIpv4")] public string AssignedIpv4 { get; set; } = "";
    [JsonPropertyName("assignedIpv6")] public string? AssignedIpv6 { get; set; }
    [JsonPropertyName("dnsServers")] public string DnsServers { get; set; } = "1.1.1.1, 8.8.8.8";
    [JsonPropertyName("allowedIps")] public string AllowedIps { get; set; } = "0.0.0.0/0";
    [JsonPropertyName("serverPublicKey")] public string ServerPublicKey { get; set; } = "";
    [JsonPropertyName("clientPublicKey")] public string ClientPublicKey { get; set; } = "";
    [JsonPropertyName("configText")] public string? ConfigText { get; set; }
    [JsonPropertyName("ipv6Supported")] public bool Ipv6Supported { get; set; }
    [JsonPropertyName("killSwitchRecommended")] public bool KillSwitchRecommended { get; set; }
}

public sealed class LoggedDeviceItem
{
    [JsonPropertyName("id")] public string Id { get; set; } = "";
    [JsonPropertyName("deviceName")] public string DeviceName { get; set; } = "";
    [JsonPropertyName("platform")] public string Platform { get; set; } = "";
    [JsonPropertyName("assignedIpv4")] public string AssignedIpv4 { get; set; } = "";
    [JsonPropertyName("lastNodeName")] public string? LastNodeName { get; set; }
    [JsonPropertyName("isCurrent")] public bool IsCurrent { get; set; }

    public string BadgeText => IsCurrent ? "当前设备" : "其他设备";
}

public sealed class ApiException : Exception
{
    public string ErrorCode { get; }
    public int StatusCode { get; }

    public ApiException(int statusCode, string errorCode, string message) : base(message)
    {
        StatusCode = statusCode;
        ErrorCode = errorCode;
    }
}
