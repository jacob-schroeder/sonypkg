using System.Numerics;
using System.Text.Json;

namespace SonyPkg.Keys;

/// <summary>Local settings read only when an operation needs them.</summary>
internal sealed class KeyFile
{
    private const string Variable = "SONYPKG_KEYS_FILE";
    private static readonly Lazy<KeyFile> Local = new(() => Load(FindPath()));

    public static KeyFile Current => Local.Value;
    public byte[] PackageKey { get; }
    public byte[] PackageIv { get; }
    public BigInteger NfsbModulus { get; }
    public int NfsbExponent { get; }

    private KeyFile(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object)
            throw new InvalidDataException("Expected a JSON object in the local key file.");

        PackageKey = ReadHex(root, "packageKey", 16);
        PackageIv = ReadHex(root, "packageIv", 16);
        NfsbModulus = new BigInteger(ReadHex(root, "nfsbModulus", 128), isUnsigned: true, isBigEndian: true);
        if (NfsbModulus <= 1 || NfsbModulus.IsEven)
            throw new InvalidDataException("Invalid nfsbModulus in the local key file.");
        if (!root.TryGetProperty("nfsbExponent", out var value) || value.ValueKind != JsonValueKind.Number ||
            !value.TryGetInt32(out var exponent) || exponent <= 1 || exponent % 2 == 0)
            throw new InvalidDataException("Invalid nfsbExponent in the local key file.");
        NfsbExponent = exponent;
    }

    private static string? FindPath()
    {
        var configured = Environment.GetEnvironmentVariable(Variable);
        if (!string.IsNullOrWhiteSpace(configured))
            return configured;

        // Only probe the source tree containing this build, never the input file's directory.
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "SonyPkg.slnx")))
                return Path.Combine(dir.FullName, "SonyPkg.Keys", "keys.local.json");
        }
        return null;
    }

    internal static KeyFile Load(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            throw new InvalidDataException($"No local key file found. Set {Variable} to the path of your JSON file.");

        try
        {
            using var stream = File.OpenRead(path);
            using var document = JsonDocument.Parse(stream, new JsonDocumentOptions { AllowDuplicateProperties = false });
            return new KeyFile(document.RootElement);
        }
        catch (JsonException)
        {
            // JSON parser diagnostics can include fragments of the input.
            throw new InvalidDataException("Invalid JSON in the local key file.");
        }
    }

    private static byte[] ReadHex(JsonElement root, string name, int bytes)
    {
        if (!root.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String ||
            value.GetString() is not { } text || text.Length != bytes * 2 || !text.All(Uri.IsHexDigit))
            throw new InvalidDataException($"Expected {bytes * 2} hex characters for {name} in the local key file.");
        return Convert.FromHexString(text);
    }
}
