using System.Security.Cryptography;

namespace SonyPkg.Core.Reading;

/// <summary>
/// Result of checking the DLM V2 main-header signature (uac_signature, 0x70..0x170).
/// </summary>
/// <param name="Verified">True when the field is well formed and its digest matches the content.</param>
/// <param name="StoredDigest">First 32 bytes of the fresh-chain CBC decryption of the on-disk field.</param>
/// <param name="ComputedDigest">SHA-256 recomputed over the file with the field zeroed.</param>
/// <param name="FieldTailIsZero">True when bytes 0x90..0x170 of the field decrypt to 224 zero bytes.</param>
public sealed record FileSignatureVerification(
    bool Verified,
    ReadOnlyMemory<byte> StoredDigest,
    ReadOnlyMemory<byte> ComputedDigest,
    bool FieldTailIsZero)
{
    /// <summary>VERIFIED, STALE (well-formed field whose digest no longer matches) or MALFORMED.</summary>
    public string Status =>
        Verified ? "VERIFIED" : FieldTailIsZero ? "STALE" : "MALFORMED";
}

/// <summary>
/// Verifies and builds the main-header signature field of a DLM V2 package.
/// <para>
/// The 256-byte field at 0x70 stores, on disk,
/// <c>AES-128-CBC(SHA-256(target) || 224 zero bytes)</c> encrypted as its own CBC
/// stream starting from the package IV — the chain restarts at 0x70 and does not
/// continue from the header-prefix chain. The target is the whole file with the
/// signature field zeroed, except that the 112-byte header prefix stays in its
/// on-disk (encrypted) form:
/// <c>target = file[0x00..0x70) || 256 zero bytes || file[0x170..EOF)</c>.
/// It is a plain SHA-256, not HMAC; the AES wrapping (not the hash) is what ties
/// the signature to the package key. This mirrors the TV-side
/// <c>x_dlm_integrity_check</c> in <c>basic/libdtv_common.so</c>; proven byte-exact
/// on both official 2017 packages — see notes/signature-0x70-SOLVED.md.
/// </para>
/// </summary>
public static class FileSignatureVerifier
{
    /// <summary>Size of the on-disk signature field (2048-bit slot; Sony uses the 256-bit digest variant).</summary>
    public const int FieldSize = 0x100;

    /// <summary>Size of the SHA-256 digest stored in the field.</summary>
    public const int DigestSize = 32;

    private const int PrefixSize = 0x70;

    /// <summary>
    /// Verifies the signature. <paramref name="rawHeader"/> is the 368-byte header exactly
    /// as stored on disk (not decrypted); <paramref name="bodyFromHeaderEnd"/> is positioned
    /// at 0x170 and is read to EOF.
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

    /// <summary>
    /// Computes the SHA-256 the TV checks: the on-disk header prefix [0x00..0x70)
    /// (still ciphertext) + 256 zero bytes (the field zeroed) + every byte of
    /// <paramref name="bodyFromHeaderEnd"/> (raw, as stored).
    /// </summary>
    public static byte[] ComputeDigest(ReadOnlySpan<byte> rawHeader, Stream bodyFromHeaderEnd)
    {
        // IncrementalHash, not SHA256.TransformBlock: this environment's BCL
        // returns an empty array from TransformFinalBlock on incremental hashes.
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

    /// <summary>
    /// Decrypts the 256-byte field as stored on disk: its own AES-128-CBC stream
    /// from the package IV (a fresh chain at 0x70, not a header-chain continuation).
    /// </summary>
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

    /// <summary>
    /// Builds the 256-byte on-disk field for a 32-byte digest (inverse of
    /// <see cref="DecryptField"/>), i.e. re-signs content whose digest is known.
    /// </summary>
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