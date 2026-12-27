using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using VpnClient.Models;

namespace VpnClient.Services;

// Only pass fixed event names. Never serialize exceptions, commands, URLs or request data.
internal static class ClientLog
{
    internal static readonly string Folder = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "WgMultiNodeVpn", "logs");
    private static readonly LogFiles Files = new(Folder);
    private static readonly string Session = Guid.NewGuid().ToString("N")[..10];
    private static readonly JsonSerializerOptions Options = new() { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    internal static void Write(string operation, Exception? error = null, int? status = null,
        long? ms = null, int? exit = null, string? detail = null, string? level = null)
    {
        try
        {
            Files.Append(Format(operation, error, status, ms, exit, detail, level));
        }
        catch (Exception e) { Debug.WriteLine("Diagnostic write failed: " + e.GetType().Name); }
    }

    internal static string Format(string operation, Exception? error = null, int? status = null,
        long? ms = null, int? exit = null, string? detail = null, string? level = null)
    {
        var root = error?.GetBaseException();
        var api = error as ApiException;
        var code = api?.ErrorCode switch
        {
            null => error?.Message switch
            {
                "未安装 WireGuard，请先安装后重试。" => "WIREGUARD_MISSING",
                "WireGuard 组件不完整，请修复安装后重试。" => "CLI_MISSING",
                "请退出客户端，右键选择“以管理员身份运行”。" => "ADMIN_REQUIRED",
                "WgDesk 已在运行，请先断开原隧道。" => "ADAPTER_BUSY",
                "请先退出其他版本的 WgVpnClient，再点击连接。" => "OTHER_INSTANCE",
                "本地安全密钥读取失败" => "KEY_UNAVAILABLE",
                "读取握手状态超时" => "WG_QUERY_TIMEOUT",
                _ => null
            },
            "DEVICE_REVOKED" or "DUPLICATE_KEY" or "INVALID_CREDENTIALS" or "INVALID_PUBLIC_KEY"
                or "KEY_ALREADY_USED_OR_REVOKED" or "NODE_IN_MAINTENANCE" or "NODE_NOT_FOUND"
                or "NOT_FOUND" or "USER_DISABLED" or "USER_SESSION_RESET" or "VALIDATION_ERROR"
                or "WRONG_PASSWORD" or "UNAUTHORIZED" or "HTTP_ERROR"
                or "USERNAME_TAKEN" or "RATE_LIMIT" or "PENDING_APPROVAL" => api.ErrorCode,
            _ => "OTHER"
        };
        return JsonSerializer.Serialize(new
        {
            time = DateTimeOffset.Now, session = Session, pid = Environment.ProcessId,
            level = level ?? (error == null ? "INFO" : "ERROR"), operation, detail,
            status = status ?? api?.StatusCode, ms, exit, code,
            type = error?.GetType().Name, cause = root?.GetType().Name,
            hresult = root?.HResult.ToString("X8"),
            native = (root as System.ComponentModel.Win32Exception)?.NativeErrorCode,
            socket = (root as SocketException)?.SocketErrorCode.ToString(),
            http = (error as HttpRequestException)?.HttpRequestError.ToString(),
            frames = error == null ? null : new StackTrace(error, false).GetFrames()
                .Select(f => f.GetMethod()).Where(m => m?.DeclaringType?.Assembly == typeof(ClientLog).Assembly)
                .Take(6).Select(m => m!.DeclaringType!.Name + "." + m.Name).ToArray()
        }, Options);
    }

    internal static void Export(string destination) => Files.Export(destination);
}

internal sealed class LogFiles(string folder, int limit = 2 * 1024 * 1024)
{
    private readonly object gate = new();
    private const int Count = 5;
    private string FileAt(int index) => Path.Combine(folder, index == 0 ? "client.jsonl" : $"client.{index}.jsonl");

    internal void Append(string entry)
    {
        lock (gate)
        {
            Directory.CreateDirectory(folder);
            var file = new FileInfo(FileAt(0));
            if (file.Exists && file.Length + System.Text.Encoding.UTF8.GetByteCount(entry) + 1 > limit)
            {
                for (int i = Count - 1; i > 0; --i)
                    if (File.Exists(FileAt(i - 1))) File.Move(FileAt(i - 1), FileAt(i), true);
            }
            File.AppendAllText(file.FullName, entry + "\n");
        }
    }

    internal void Export(string destination)
    {
        lock (gate)
        {
            var files = Enumerable.Range(0, Count).Select(FileAt).Where(File.Exists).ToArray();
            if (files.Length == 0) throw new FileNotFoundException();
            using var zip = ZipFile.Open(destination, ZipArchiveMode.Create);
            foreach (var file in files)
                zip.CreateEntryFromFile(file, Path.GetFileName(file), CompressionLevel.Fastest);
        }
    }
}
