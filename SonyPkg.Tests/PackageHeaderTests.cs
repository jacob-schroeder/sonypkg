using SonyPkg.Core;
using Xunit;

namespace SonyPkg.Tests;

public sealed class PackageHeaderTests
{
    [Fact]
    public void Parse_SeparatesFullWidthVersionFromLittleEndianFields()
    {
        var bytes = CreateHeader();
        bytes.AsSpan(0x0C, 56).Fill((byte)'V');
        ReadOnlySpan<byte> metadata =
        [
            0x78, 0x56, 0x34, 0x12,
            0x04, 0x03, 0x02, 0x01,
            0x40, 0x80, 0x00, 0x01
        ];
        metadata.CopyTo(bytes.AsSpan(0x44));

        var header = PackageHeader.Parse(bytes);

        Assert.Equal(0x170, PackageHeader.Size);
        Assert.Equal("Sony", header.VendorId);
        Assert.Equal("#DH@FiRm", header.Magic);
        Assert.Equal(new string('V', 56), header.Version);
        Assert.Equal(0x12345678u, header.BuildTimeRaw);
        Assert.Equal(0x01020304u, header.DeclaredFileSize);
        Assert.Equal(new byte[] { 0x40, 0x80, 0x00, 0x01 }, header.ControlBytes.ToArray());
    }

    [Fact]
    public void Parse_TrimsNullPaddingFromTextFields()
    {
        var bytes = CreateHeader();
        "build-42"u8.CopyTo(bytes.AsSpan(0x0C));
        "SampleModel"u8.CopyTo(bytes.AsSpan(0x50));

        var header = PackageHeader.Parse(bytes);

        Assert.Equal("build-42", header.Version);
        Assert.Equal("SampleModel", header.Model);
        Assert.Equal(0u, header.BuildTimeRaw);
    }

    [Fact]
    public void Parse_PreservesAllSignatureBytesAfterFullWidthModel()
    {
        var bytes = CreateHeader();
        bytes.AsSpan(0x50, 32).Fill((byte)'M');
        bytes[0x70] = 0xAB;
        bytes[0x72] = 0xCD;
        bytes[0x90] = 0xEF;
        bytes[0x16F] = 0x42;

        var header = PackageHeader.Parse(bytes);

        Assert.Equal(new string('M', 32), header.Model);
        Assert.Equal(bytes[0x70..], header.FileSignature.ToArray());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(0x90)]
    [InlineData(0x16F)]
    public void Parse_RejectsIncompleteHeaders(int length)
    {
        var bytes = CreateHeader()[..length];
        Assert.Throws<InvalidDataException>(() => PackageHeader.Parse(bytes));
    }

    [Theory]
    [InlineData(0x00)]
    [InlineData(0x04)]
    public void Parse_RejectsInvalidVendorOrMagic(int offset)
    {
        var bytes = CreateHeader();
        bytes[offset] = 0;
        Assert.Throws<InvalidDataException>(() => PackageHeader.Parse(bytes));
    }

    private static byte[] CreateHeader()
    {
        var bytes = new byte[0x170];
        "Sony#DH@FiRm"u8.CopyTo(bytes);
        return bytes;
    }
}
