using System.Security.Cryptography;

namespace SonyPkg.Core.Reading;

/// <summary>
/// AES-128-CBC helpers
/// </summary>
internal static class PackageCrypto
{
    public static byte[] Key => Keys.KeyFile.Current.PackageKey;
    public static byte[] Iv => Keys.KeyFile.Current.PackageIv;

    /// <summary>
    /// Decrypt a region as one fixed-IV CBC stream. A trailing partial block
    /// (&lt;16 bytes) is XORed with key bytes key[i % 16] instead of being CBC-decrypted
    /// (Sony extractor rule; proven round-trip exact in tools/sony_pkg_repack.py).
    /// </summary>
    public static byte[] Decode(ReadOnlySpan<byte> data)
    {
        var input = data.ToArray();
        var aligned = input.Length - (input.Length % 16);
        var output = new byte[input.Length];
        using var aes = Aes.Create();
        aes.Key = Key;
        aes.IV = Iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var decryptor = aes.CreateDecryptor();
        if (aligned > 0)
        {
            decryptor.TransformBlock(input, 0, aligned, output, 0);
        }
        for (var i = 0; i < input.Length - aligned; i++)
        {
            output[aligned + i] = (byte)(input[aligned + i] ^ Key[i % 16]);
        }
        decryptor.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return output;
    }
}
