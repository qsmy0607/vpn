using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using VpnClient.Models;

namespace VpnClient.Services;

public sealed class VpnApiClient
{
    private readonly HttpClient _http;
    internal const string BaseUrl = "https://vpn.gptxr.net";
    public string? JwtToken { get; set; }

    internal static string DisplayError(Exception error)
    {
        if (error is HttpRequestException or TaskCanceledException ||
            error.Message.Contains(new Uri(BaseUrl).Host, StringComparison.OrdinalIgnoreCase))
            return "暂时无法连接服务，请检查网络后重试。";
        return error.Message;
    }

    public VpnApiClient()
    {
        _http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false })
        {
            Timeout = TimeSpan.FromSeconds(12)
        };
    }

    public async Task RegisterAsync(string username, string password)
    {
        var response = await SendJsonAsync<JsonElement>(HttpMethod.Post, "/api/client/auth/register",
            new { username, password });
        if (response.GetProperty("status").GetString() != "pending")
            throw new InvalidOperationException("未确认注册结果。");
    }

    public async Task<LoginResponse> LoginAsync(
        string username,
        string password,
        string deviceName,
        string deviceFingerprint,
        string wgPublicKey)
    {
        var res = await SendJsonAsync<LoginResponse>(HttpMethod.Post, "/api/client/auth/login", new
        {
            username,
            password,
            deviceName,
            platform = "Windows 11/10 (.NET 8)",
            deviceFingerprint,
            wgPublicKey
        });
        JwtToken = res.Token;
        return res;
    }

    public Task LogoutAsync() =>
        SendJsonAsync<JsonElement>(HttpMethod.Post, "/api/client/auth/logout", new { });

    public async Task<string> ChangePasswordAsync(string oldPassword, string newPassword)
    {
        var res = await SendJsonAsync<JsonElement>(HttpMethod.Post, "/api/client/account/password", new
        {
            oldPassword,
            newPassword
        });
        var newTok = res.GetProperty("token").GetString() ?? "";
        JwtToken = newTok;
        return newTok;
    }

    public async Task<List<ClientNodeItem>> GetNodesAsync()
    {
        var doc = await SendJsonAsync<JsonElement>(HttpMethod.Get, "/api/client/nodes");
        return JsonSerializer.Deserialize<List<ClientNodeItem>>(doc.GetProperty("nodes").GetRawText()) ?? [];
    }

    public async Task<DeviceConfigBundle> PullNodeConfigAsync(string nodeId, string action = "connect")
    {
        var doc = await SendJsonAsync<JsonElement>(HttpMethod.Post, "/api/client/config", new
        {
            nodeId,
            action
        });
        return JsonSerializer.Deserialize<DeviceConfigBundle>(doc.GetProperty("config").GetRawText())
               ?? throw new InvalidOperationException("Invalid config response");
    }

    public Task ReportEventAsync(string action, string? nodeId) =>
        SendJsonAsync<JsonElement>(HttpMethod.Post, "/api/client/events", new
        {
            action,
            nodeId
        });

    public async Task<List<LoggedDeviceItem>> GetDevicesAsync()
    {
        var doc = await SendJsonAsync<JsonElement>(HttpMethod.Get, "/api/client/devices");
        return JsonSerializer.Deserialize<List<LoggedDeviceItem>>(doc.GetProperty("devices").GetRawText()) ?? [];
    }

    public Task RevokeDeviceAsync(string deviceId) =>
        SendJsonAsync<JsonElement>(HttpMethod.Post, $"/api/client/devices/{Uri.EscapeDataString(deviceId)}/revoke", new { });

    public async Task<string?> CheckControlPlaneSeenIpAsync()
    {
        try
        {
            var doc = await SendJsonAsync<JsonElement>(HttpMethod.Get, "/api/client/egress-check");
            return doc.GetProperty("ip").GetString();
        }
        catch
        {
            return null;
        }
    }

    private async Task<T> SendJsonAsync<T>(HttpMethod method, string path, object? body = null,
        [System.Runtime.CompilerServices.CallerMemberName] string operation = "")
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        int? status = null;
        try
        {
            var result = await RequestAsync<T>(method, path, body, value => status = value);
            ClientLog.Write("api." + operation, status: status, ms: sw.ElapsedMilliseconds);
            return result;
        }
        catch (Exception error)
        {
            ClientLog.Write("api." + operation, error, status, sw.ElapsedMilliseconds);
            throw;
        }
    }

    private async Task<T> RequestAsync<T>(HttpMethod method, string path, object? body, Action<int> onResponse)
    {
        var url = BaseUrl + path;
        using var req = new HttpRequestMessage(method, url);
        if (!string.IsNullOrWhiteSpace(JwtToken))
        {
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", JwtToken);
        }
        if (body != null)
        {
            var json = JsonSerializer.Serialize(body);
            req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        using var resp = await _http.SendAsync(req);
        onResponse((int)resp.StatusCode);
        var text = await resp.Content.ReadAsStringAsync();

        if (!resp.IsSuccessStatusCode)
        {
            string code = "HTTP_ERROR";
            string message = $"请求失败 ({(int)resp.StatusCode})";
            try
            {
                using var errDoc = JsonDocument.Parse(text);
                if (errDoc.RootElement.TryGetProperty("error", out var eProp))
                    code = eProp.GetString() ?? code;
                if (errDoc.RootElement.TryGetProperty("message", out var mProp))
                    message = mProp.GetString() ?? message;
            }
            catch
            {
                // Ignore JSON parse error
            }
            throw new ApiException((int)resp.StatusCode, code, message);
        }

        return JsonSerializer.Deserialize<T>(text)
               ?? throw new InvalidOperationException("Empty response payload");
    }
}
