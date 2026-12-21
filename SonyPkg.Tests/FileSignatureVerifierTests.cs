using System.Security.Cryptography;
using SonyPkg.Core;
using SonyPkg.Core.Reading;
using Xunit;

namespace SonyPkg.Tests;

public sealed class FileSignatureVerifierTests : IClassFixture<SyntheticKeyFile>
{
    /// <summary>
    /// A raw (on-disk form) 368-byte header: magic plus a deterministic
    /// nonzero prefix, independent of the synthetic test configuration.
    /// </summary>
    private static byte[] CreateRawHeader()
    {
        var header = new byte[PackageHeader.Size];
        new Random(42).NextBytes(header);
        "Sony#DH@FiRm"u8.CopyTo(header);
        header[0x6F] = 0x00;
        return header;
    }

    private static byte[] CreateBody()
    {
        var body = new byte[5000];
        new Random(7).NextBytes(body);
        return body;
    }

    /// <summary>Signs like the producer does: digest over prefix+zeroed field+body, AES-wrapped.</summary>
    private static void SignInto(byte[] rawHeader, byte[] body)
    {
        var digest = FileSignatureVerifier.ComputeDigest(rawHeader, new MemoryStream(body));
        FileSignatureVerifier.BuildField(digest).CopyTo(rawHeader.AsSpan(0x70));
    }

    [Fact]
    public void Verify_AcceptsCorrectlySignedPackage()
    {
        var rawHeader = CreateRawHeader();
        var body = CreateBody();
        SignInto(rawHeader, body);

        var verification = FileSignatureVerifier.Verify(rawHeader, new MemoryStream(body));

        Assert.True(verification.Verified);
        Assert.True(verification.FieldTailIsZero);
        Assert.Equal("VERIFIED", verification.Status);
        Assert.True(verification.StoredDigest.Span.SequenceEqual(verification.ComputedDigest.Span));
        // Acceptance also proves the fresh CBC chain at 0x70: a decryption that
        // continued the header-prefix chain would yield a different first block.
    }

    [Fact]
    public void Verify_RejectsTamperedBody()
    {
        var rawHeader = CreateRawHeader();
        var body = CreateBody();
        SignInto(rawHeader, body);
        body[1234] ^= 0xFF;

        var verification = FileSignatureVerifier.Verify(rawHeader, new MemoryStream(body));

        Assert.False(verification.Verified);
        Assert.True(verification.FieldTailIsZero);
        Assert.Equal("STALE", verification.Status);
        Assert.False(verification.StoredDigest.Span.SequenceEqual(verification.ComputedDigest.Span));
    }

    [Fact]
    public void Verify_RejectsTamperedHeaderPrefix()
    {
        var rawHeader = CreateRawHeader();
        var body = CreateBody();
        SignInto(rawHeader, body);
        rawHeader[0x20] ^= 0xFF; // inside the ciphertext prefix that the digest covers

        var verification = FileSignatureVerifier.Verify(rawHeader, new MemoryStream(body));

        Assert.False(verification.Verified);
        Assert.Equal("STALE", verification.Status);
    }

    [Fact]
    public void Verify_FlagsNonZeroFieldTailAsMalformed()
    {
        var rawHeader = CreateRawHeader();
        var body = CreateBody();
        SignInto(rawHeader, body);
        rawHeader[0x90] ^= 0xFF; // inside the 224-byte tail that must decrypt to zeros

        var verification = FileSignatureVerifier.Verify(rawHeader, new MemoryStream(body));

        Assert.False(verification.FieldTailIsZero);
        Assert.False(verification.Verified);
        Assert.Equal("MALFORMED", verification.Status);
    }

    [Fact]
    public void ComputeDigest_CoversCiphertextPrefixZeroedFieldAndBody()
    {
        var rawHeader = CreateRawHeader();
        var body = CreateBody();
        var input = new byte[0x70 + 0x100 + body.Length];
        rawHeader[..0x70].CopyTo(input);
        body.CopyTo(input.AsSpan(0x170));
        var expected = SHA256.HashData(input);

        Assert.Equal(expected, FileSignatureVerifier.ComputeDigest(rawHeader, new MemoryStream(body)));
    }

    [Fact]
    public void BuildField_RoundTripsThroughDecryptField()
    {
        var digest = SHA256.HashData("digest-input"u8);

        var field = FileSignatureVerifier.BuildField(digest);
        var plain = FileSignatureVerifier.DecryptField(field);

        Assert.Equal(0x100, field.Length);
        Assert.True(digest.AsSpan().SequenceEqual(plain[..FileSignatureVerifier.DigestSize]));
        Assert.False(plain[FileSignatureVerifier.DigestSize..].ContainsAnyExcept((byte)0));
    }

    [Fact]
    public void BuildField_RejectsWrongDigestLength()
    {
        Assert.Throws<ArgumentException>(() => FileSignatureVerifier.BuildField(new byte[16]));
    }

    [Fact]
    public void Verify_RejectsShortHeader()
    {
        Assert.Throws<InvalidDataException>(
            () => FileSignatureVerifier.Verify(new byte[0x70], Stream.Null));
    }
}
