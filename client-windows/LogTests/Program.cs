using System.IO;
using System.IO.Compression;
using System.Text.Json;
using VpnClient.Models;
using VpnClient.Services;

static void Check(bool ok) { if (!ok) throw new Exception("Log assertion failed"); }
var sample = new byte[] { 1, 2, 3 };
var manifest = JsonSerializer.Serialize(new {version="1.1.10", size=3, sha256=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(sample))});
Check(DesktopUpdate.Parse(manifest, new Version("1.1.10.0")) == null);
Check(DesktopUpdate.Parse(manifest, new Version("1.2.0")) == null);
var update = DesktopUpdate.Parse(manifest, new Version("1.1.9.0"))!;
await update.VerifyAsync(new MemoryStream(sample));
foreach (var bad in new[]{new byte[3],new byte[2]})
{
    try { await update.VerifyAsync(new MemoryStream(bad)); throw new Exception("Invalid package accepted"); }
    catch (InvalidDataException) { }
}
Console.WriteLine("PASS: update version, rollback, hash and size checks");
var node = new ClientNodeItem { Host = "sg1.vpn.example.com", OnlineStatus = "online" };
Check(node.IsExample && !node.IsAvailable && !node.UnavailableMessage.Contains("WireGuard"));
node.Host = "203.0.113.10";
Check(node.IsAvailable);
node.IsMaintenance = true;
Check(!node.IsAvailable && node.UnavailableMessage.Contains("维护"));
node.IsMaintenance = false;
node.OnlineStatus = "offline";
Check(!node.IsAvailable && node.DisplayLatency == "暂不可用");
Console.WriteLine("PASS: example, available, maintenance and offline nodes");
const string sensitive = "DO_NOT_EXPORT";
var entry = ClientLog.Format("api.LoginAsync", new ApiException(401, "INVALID_CREDENTIALS", sensitive));
Check(!entry.Contains(sensitive) && entry.Contains("INVALID_CREDENTIALS") && entry.Contains("401"));
Check(!ClientLog.Format("api.test", new ApiException(400, sensitive, sensitive)).Contains(sensitive));
Check(!ClientLog.Format("probe", new IOException(sensitive, new Exception(sensitive))).Contains(sensitive));
var temp = Directory.CreateTempSubdirectory("vpn-log-test-");
try
{
    var files = new LogFiles(temp.FullName, 1024);
    File.WriteAllText(Path.Combine(temp.FullName, "client-state.json"), sensitive);
    Parallel.For(0, 100, i => files.Append(ClientLog.Format("probe", ms: i)));
    files.Append(entry);
    var archive = Path.Combine(temp.FullName, "test.zip");
    files.Export(archive);
    using var zip = ZipFile.OpenRead(archive);
    Check(zip.Entries.Count == 5);
    foreach (var file in zip.Entries)
    {
        Check(file.Name.EndsWith(".jsonl") && file.Length <= 1024);
        using var reader = new StreamReader(file.Open());
        while (reader.ReadLine() is string line)
        {
            Check(!line.Contains(sensitive));
            using var json = JsonDocument.Parse(line);
            Check(json.RootElement.TryGetProperty("operation", out _));
        }
    }
    Check(File.ReadAllText(Path.Combine(temp.FullName, "client.jsonl")).Contains(entry));
    Console.WriteLine("PASS: redaction, concurrent writes, rotation, JSON parsing and ZIP isolation");
}
finally { temp.Delete(true); }
