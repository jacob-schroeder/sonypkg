using SonyPkg.Core;
using SonyPkg.Core.Manifests;
using SonyPkg.Core.Nfsb;
using SonyPkg.Core.Reading;
using Xunit;

namespace SonyPkg.Tests;

public sealed class FirmwarePackageTests
{
    private static readonly byte[] Digest = Enumerable.Repeat((byte)0x5A, 32).ToArray();
    private static readonly FileSignatureVerification Signature = new(true, Digest, Digest, true);
    private static readonly PakEntry Pak = new("root", PackageHeader.Size, 0, 40, 40, null, true, null);
    private static readonly FirmwarePackage Package = new(
        new PackageHeader("Sony", "#DH@FiRm", "test", 0, PackageHeader.Size + 100, default, "Model", default),
        PackageHeader.Size + 100, [Pak], null, [], Signature);

    [Fact]
    public void ChecksPassed_RequiresMatchingFileSizeValidBodiesAndNoWarnings()
    {
        Assert.True(Package.FileSizeMatches);
        Assert.True(Package.ChecksPassed);
        Assert.False((Package with { FileSize = Package.FileSize + 1 }).ChecksPassed);
        Assert.False((Package with { Paks = [] }).ChecksPassed);
        Assert.False((Package with { Paks = [Pak with { BodyHashValid = false }] }).ChecksPassed);
        Assert.False((Package with { Warnings = ["Incomplete manifest"] }).ChecksPassed);
    }

    [Fact]
    public void ChecksPassed_RequiresVerifiedFileSignature()
    {
        Assert.False((Package with { FileSignature = null }).ChecksPassed);
        Assert.False((Package with { FileSignature = Signature with { Verified = false } }).ChecksPassed);
        Assert.True(Package.ChecksPassed);
    }

    [Theory]
    [InlineData(100L, 100L, true)]
    [InlineData(40L, 100L, false)]
    [InlineData(100L, null, false)]
    [InlineData(null, null, false)]
    public void ChecksPassed_RequiresManifestSizesToMatchCompleteRecords(long? declared, long? actual, bool expected)
    {
        var image = new SoftwareImage("root", "Root", "rootfs", "", [], declared, null, "", actual);
        var manifest = new PackageManifest(new Dictionary<string, string>(), [image]);

        Assert.Equal(100, Pak.RecordSize);
        Assert.Equal(expected, image.SizeMatches);
        Assert.Equal(expected, (Package with { Manifest = manifest }).ChecksPassed);
    }

    [Theory]
    [InlineData(true, true, true, true, true)]
    [InlineData(true, true, true, null, true)]
    [InlineData(true, true, true, false, false)]
    [InlineData(false, true, true, true, false)]
    [InlineData(true, false, true, true, false)]
    [InlineData(true, true, false, true, false)]
    public void ChecksPassed_IncludesEveryApplicableImageCheck(bool root, bool blocks, bool tail, bool? rsa, bool expected)
    {
        var verification = new NfsbVerification(root, blocks, tail, rsa, "");
        var header = new NfsbHeader(0, 0, 0, 0, 0, "", 0, "", "", default);
        var image = new NfsbImage(header, true, verification);
        var package = Package with { Paks = [Pak with { FileSystem = image }] };

        Assert.Equal(expected, verification.Passed);
        Assert.Equal(expected, package.ChecksPassed);
    }
}
