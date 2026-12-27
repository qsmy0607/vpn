using System.IO;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;

namespace VpnClient.Services;

internal sealed record DesktopUpdate(Version Version, long Size, string Sha256)
{
    private static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false })
    {
        BaseAddress = new Uri("https://vpn.gptxr.net/downloads/"),
        MaxResponseContentBufferSize = 8192,
        Timeout = TimeSpan.FromSeconds(15)
    };

    internal static DesktopUpdate? Parse(string json, Version current)
    {
        var item = JsonSerializer.Deserialize<DesktopUpdate>(json, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        if (item?.Version == null || item.Version.Build < 0 || item.Version.Revision >= 0 ||
            item.Size is < 1 or > 300_000_000 || item.Sha256?.Length != 64 || !item.Sha256.All(Uri.IsHexDigit))
            throw new InvalidDataException();
        return item.Version > current ? item : null;
    }

    internal static async Task<DesktopUpdate?> CheckAsync() =>
        Parse(await Http.GetStringAsync("windows.json"), typeof(DesktopUpdate).Assembly.GetName().Version!);

    internal async Task VerifyAsync(Stream file)
    {
        if (file.Length != Size) throw new InvalidDataException();
        file.Position = 0;
        if (!Convert.ToHexString(await SHA256.HashDataAsync(file)).Equals(Sha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
    }

    internal async Task<string> DownloadAsync(Action<int> progress)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(10));
        var token = timeout.Token;
        using var response = await Http.GetAsync("Lantu-Windows-x64.msi?v=" + Version, HttpCompletionOption.ResponseHeadersRead, token);
        response.EnsureSuccessStatusCode();
        await using var input = await response.Content.ReadAsStreamAsync(token);
        var path = Path.Combine(Path.GetTempPath(), $"Lantu-{Guid.NewGuid():N}.msi");
        await using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, 65536, true))
        {
            var buffer = new byte[65536];
            int read;
            while ((read = await input.ReadAsync(buffer, token)) != 0)
            {
                if (file.Position + read > Size) throw new InvalidDataException();
                await file.WriteAsync(buffer.AsMemory(0, read), token);
                progress((int)(100 * file.Position / Size));
            }
            await VerifyAsync(file);
        }
        return path;
    }
}
