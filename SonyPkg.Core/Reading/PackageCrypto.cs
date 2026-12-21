using System.Security.Cryptography;

namespace SonyPkg.Core.Reading;

internal static class PackageCrypto
{
    public static byte[] Key => Keys.KeyFile.Current.PackageKey;
    public static byte[] Iv => Keys.KeyFile.Current.PackageIv;

    public static byte[] Decode(ReadOnlySpan<byte> data)
    {
        var input = data.ToArray();
        // A short final block still contains data. Treating it as padding loses bytes.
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
