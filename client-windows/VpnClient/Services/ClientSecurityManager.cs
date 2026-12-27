using System.IO;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace VpnClient.Services;

/// <summary>
/// Provides Windows DPAPI encryption (Crypt32.dll), RFC 7748 Curve25519 WireGuard key generation,
/// device fingerprint persistence, and Windows startup registry management.
/// Private keys NEVER leave the machine and are NEVER written in plaintext or logs.
/// </summary>
public static class ClientSecurityManager
{
    private static readonly string AppDataFolder = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "WgMultiNodeVpn");

    private static readonly string StateFilePath = Path.Combine(AppDataFolder, "client-state.json");
    private const string StartupRegistryKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string StartupValueName = "WgMultiNodeVpnClient";

    public sealed class PersistedClientState
    {
        public string Username { get; set; } = "";
        public string DeviceFingerprint { get; set; } = "";
        public string? EncryptedJwt { get; set; }
        public string? EncryptedWgPrivateKey { get; set; }
        public string? WgPublicKey { get; set; }
        public bool AutoReconnect { get; set; } = true;
        public bool BlockUntunneledIpv6 { get; set; } = true;
        public string RoutingMode { get; set; } = "global"; // "global" or "rule"
        public string? LastSelectedNodeId { get; set; }
    }

    public static PersistedClientState LoadState()
    {
        Directory.CreateDirectory(AppDataFolder);
        if (File.Exists(StateFilePath))
        {
            try
            {
                var json = File.ReadAllText(StateFilePath, Encoding.UTF8);
                var loaded = JsonSerializer.Deserialize<PersistedClientState>(json);
                if (loaded != null)
                {
                    // Retire the editable endpoint without forwarding another server's session.
                    using var previous = JsonDocument.Parse(json);
                    if (previous.RootElement.TryGetProperty("ServerUrl", out var legacy))
                    {
                        if (!string.Equals(legacy.ToString().TrimEnd('/'), VpnApiClient.BaseUrl,
                                StringComparison.OrdinalIgnoreCase))
                        {
                            loaded.EncryptedJwt = null;
                            loaded.LastSelectedNodeId = null;
                        }
                        SaveState(loaded);
                    }
                    if (string.IsNullOrWhiteSpace(loaded.DeviceFingerprint))
                    {
                        loaded.DeviceFingerprint = GenerateDeviceFingerprint();
                        SaveState(loaded);
                    }
                    EnsureDeviceKeyPair(loaded);
                    return loaded;
                }
            }
            catch (Exception error)
            {
                ClientLog.Write("state.load", error);
                // Fallback to fresh state if corrupted
            }
        }

        var fresh = new PersistedClientState
        {
            DeviceFingerprint = GenerateDeviceFingerprint()
        };
        EnsureDeviceKeyPair(fresh);
        SaveState(fresh);
        return fresh;
    }

    public static void SaveState(PersistedClientState state)
    {
        Directory.CreateDirectory(AppDataFolder);
        var json = JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(StateFilePath, json, Encoding.UTF8);
    }

    public static void RotateWireGuardKeyPair(PersistedClientState state)
    {
        var (privB64, pubB64) = Curve25519WireGuard.GenerateKeyPair();
        state.EncryptedWgPrivateKey = ProtectStringDpapi(privB64);
        state.WgPublicKey = pubB64;
        state.DeviceFingerprint = GenerateDeviceFingerprint();
        SaveState(state);
    }

    private static void EnsureDeviceKeyPair(PersistedClientState state)
    {
        if (!string.IsNullOrWhiteSpace(state.EncryptedWgPrivateKey) &&
            !string.IsNullOrWhiteSpace(state.WgPublicKey))
        {
            return;
        }
        var (privB64, pubB64) = Curve25519WireGuard.GenerateKeyPair();
        state.EncryptedWgPrivateKey = ProtectStringDpapi(privB64);
        state.WgPublicKey = pubB64;
    }

    private static string GenerateDeviceFingerprint()
    {
        var raw = $"{Environment.MachineName}-{Environment.UserName}-{Guid.NewGuid():N}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return "win-" + Convert.ToHexString(hash)[..20].ToLowerInvariant();
    }

    // ---------------- Windows Startup Registry ----------------
    public static bool IsLaunchOnStartupEnabled()
    {
        using var key = Registry.CurrentUser.OpenSubKey(StartupRegistryKey, writable: false);
        var val = key?.GetValue(StartupValueName) as string;
        return !string.IsNullOrWhiteSpace(val);
    }

    public static void SetLaunchOnStartup(bool enable)
    {
        using var key = Registry.CurrentUser.OpenSubKey(StartupRegistryKey, writable: true);
        if (key == null) return;
        if (enable)
        {
            var exePath = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "WgVpnClient.exe");
            key.SetValue(StartupValueName, $"\"{exePath}\" --minimized");
        }
        else
        {
            key.DeleteValue(StartupValueName, throwOnMissingValue: false);
        }
    }

    // ---------------- Windows DPAPI via Crypt32.dll ----------------
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DataBlob pDataIn,
        IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DataBlob pDataOut);

    public static string ProtectStringDpapi(string plaintext)
    {
        var bytes = Encoding.UTF8.GetBytes(plaintext);
        var inHandle = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var inBlob = new DataBlob
            {
                cbData = bytes.Length,
                pbData = inHandle.AddrOfPinnedObject()
            };
            if (!CryptProtectData(ref inBlob, "WgVpnSecret", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, out var outBlob))
            {
                throw new InvalidOperationException("DPAPI CryptProtectData failed");
            }
            try
            {
                var cipher = new byte[outBlob.cbData];
                Marshal.Copy(outBlob.pbData, cipher, 0, outBlob.cbData);
                return Convert.ToBase64String(cipher);
            }
            finally
            {
                Marshal.FreeHGlobal(outBlob.pbData);
            }
        }
        finally
        {
            Array.Clear(bytes, 0, bytes.Length);
            inHandle.Free();
        }
    }

    public static string? UnprotectStringDpapi(string? encryptedBase64)
    {
        if (string.IsNullOrWhiteSpace(encryptedBase64)) return null;
        try
        {
            var cipher = Convert.FromBase64String(encryptedBase64);
            var inHandle = GCHandle.Alloc(cipher, GCHandleType.Pinned);
            try
            {
                var inBlob = new DataBlob
                {
                    cbData = cipher.Length,
                    pbData = inHandle.AddrOfPinnedObject()
                };
                if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, 0, out var outBlob))
                {
                    ClientLog.Write("state.unprotect.failed", new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
                    return null;
                }
                try
                {
                    var plain = new byte[outBlob.cbData];
                    Marshal.Copy(outBlob.pbData, plain, 0, outBlob.cbData);
                    var result = Encoding.UTF8.GetString(plain);
                    Array.Clear(plain, 0, plain.Length);
                    return result;
                }
                finally
                {
                    Marshal.FreeHGlobal(outBlob.pbData);
                }
            }
            finally
            {
                inHandle.Free();
            }
        }
        catch (Exception error)
        {
            ClientLog.Write("state.unprotect.failed", error);
            return null;
        }
    }
}

/// <summary>
/// Pure RFC 7748 X25519 scalar multiplication over GF(2^255 - 19) for WireGuard key derivation.
/// Zero external library dependencies.
/// </summary>
public static class Curve25519WireGuard
{
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;
    private static readonly BigInteger A24 = new(121665);

    public static (string PrivateKeyBase64, string PublicKeyBase64) GenerateKeyPair()
    {
        var priv = RandomNumberGenerator.GetBytes(32);
        priv[0] &= 248;
        priv[31] &= 127;
        priv[31] |= 64;

        var pub = ScalarMultBase(priv);
        var privB64 = Convert.ToBase64String(priv);
        var pubB64 = Convert.ToBase64String(pub);
        Array.Clear(priv, 0, priv.Length);
        return (privB64, pubB64);
    }

    public static byte[] ScalarMultBase(ReadOnlySpan<byte> clampedScalar)
    {
        var k = new byte[32];
        clampedScalar.CopyTo(k);
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;

        BigInteger x1 = 9;
        BigInteger x2 = 1;
        BigInteger z2 = 0;
        BigInteger x3 = 9;
        BigInteger z3 = 1;
        int swap = 0;

        for (int t = 254; t >= 0; t--)
        {
            int kt = (k[t >> 3] >> (t & 7)) & 1;
            swap ^= kt;
            CSwap(swap, ref x2, ref x3);
            CSwap(swap, ref z2, ref z3);
            swap = kt;

            var a = Mod(x2 + z2);
            var aa = Mod(a * a);
            var b = Mod(x2 - z2);
            var bb = Mod(b * b);
            var e = Mod(aa - bb);
            var c = Mod(x3 + z3);
            var d = Mod(x3 - z3);
            var da = Mod(d * a);
            var cb = Mod(c * b);

            x3 = Mod((da + cb) * (da + cb));
            z3 = Mod(x1 * Mod((da - cb) * (da - cb)));
            x2 = Mod(aa * bb);
            z2 = Mod(e * (aa + Mod(A24 * e)));
        }

        CSwap(swap, ref x2, ref x3);
        CSwap(swap, ref z2, ref z3);

        var zInv = BigInteger.ModPow(z2, P - 2, P);
        var res = Mod(x2 * zInv);

        var raw = res.ToByteArray(isUnsigned: true, isBigEndian: false);
        var outBytes = new byte[32];
        Array.Copy(raw, outBytes, Math.Min(32, raw.Length));
        return outBytes;
    }

    private static BigInteger Mod(BigInteger v)
    {
        var r = v % P;
        return r < 0 ? r + P : r;
    }

    private static void CSwap(int swap, ref BigInteger a, ref BigInteger b)
    {
        if (swap != 0)
        {
            (a, b) = (b, a);
        }
    }
}
