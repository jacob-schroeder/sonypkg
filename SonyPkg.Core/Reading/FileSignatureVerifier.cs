using System.Security.Cryptography;

namespace SonyPkg.Core.Reading;

public sealed record FileSignatureVerification(
    bool Verified,
    ReadOnlyMemory<byte> StoredDigest,
    ReadOnlyMemory<byte> ComputedDigest,
    bool FieldTailIsZero)
{
    public string Status =>
        Verified ? "VERIFIED" : FieldTailIsZero ? "STALE" : "MALFORMED";
}

public static class FileSignatureVerifier
{
    public const int FieldSize = 0x100;

    public const int DigestSize = 32;

    private const int PrefixSize = 0x70;

    /// <summary>
    /// The signature at 0x70 has its own CBC stream. Keep the original 368
    /// header bytes for this check, since <see cref="PackageHeader.Parse"/>
    /// takes a decoded header. The body stream is read from 0x170 to EOF.
    /// </summary>
    public static FileSignatureVerification Verify(ReadOnlySpan<byte> rawHeader, Stream bodyFromHeaderEnd)
    {
        if (rawHeader.Length < PackageHeader.Size)
            throw new InvalidDataException($"Incomplete DLM V2 header. Expected {PackageHeader.Size} bytes, got {rawHeader.Length}.");

        var plain = DecryptField(rawHeader[PrefixSize..PackageHeader.Size]);
        var stored = plain[..DigestSize];
        var tailIsZero = !plain[DigestSize..].ContainsAnyExcept((byte)0);
        var computed = ComputeDigest(rawHeader, bodyFromHeaderEnd);
        return new FileSignatureVerification(
            tailIsZero && stored.SequenceEqual(computed),
            stored.ToArray(),
            computed,
            tailIsZero);
    }

    public static byte[] ComputeDigest(ReadOnlySpan<byte> rawHeader, Stream bodyFromHeaderEnd)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        sha.AppendData(rawHeader[..PrefixSize]);
        sha.AppendData(new byte[FieldSize]);
        var chunk = new byte[1 << 20];
        var read = bodyFromHeaderEnd.Read(chunk);
        while (read > 0)
        {
            sha.AppendData(chunk.AsSpan(0, read));
            read = bodyFromHeaderEnd.Read(chunk);
        }

        return sha.GetHashAndReset();
    }

    public static byte[] DecryptField(ReadOnlySpan<byte> field)
    {
        var input = field.ToArray();
        var output = new byte[input.Length];
        using var aes = Aes.Create();
        aes.Key = PackageCrypto.Key;
        aes.IV = PackageCrypto.Iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var decryptor = aes.CreateDecryptor();
        decryptor.TransformBlock(input, 0, input.Length, output, 0);
        decryptor.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return output;
    }

    public static byte[] BuildField(ReadOnlySpan<byte> digest)
    {
        if (digest.Length != DigestSize)
            throw new ArgumentException($"Digest must be {DigestSize} bytes.", nameof(digest));

        var plain = new byte[FieldSize];
        digest.CopyTo(plain);
        var output = new byte[FieldSize];
        using var aes = Aes.Create();
        aes.Key = PackageCrypto.Key;
        aes.IV = PackageCrypto.Iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.None;
        using var encryptor = aes.CreateEncryptor();
        encryptor.TransformBlock(plain, 0, plain.Length, output, 0);
        encryptor.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return output;
    }
}