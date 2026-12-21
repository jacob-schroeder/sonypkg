using SonyPkg.Core.Manifests;
using SonyPkg.Core.Reading;

namespace SonyPkg.Core;

public sealed record FirmwarePackage(
    PackageHeader Header,
    long FileSize,
    IReadOnlyList<PakEntry> Paks,
    PackageManifest? Manifest,
    IReadOnlyList<string> Warnings,
    FileSignatureVerification? FileSignature = null)
{
    public bool FileSizeMatches => Header.DeclaredFileSize == FileSize;

    public bool ChecksPassed =>
        Warnings.Count == 0 && FileSizeMatches && Paks.Count > 0 &&
        FileSignature?.Verified == true &&
        Paks.All(pak => pak.BodyHashValid && pak.FileSystem?.Verification.Passed is not false) &&
        (Manifest is null || Manifest.Images.All(image => image.SizeMatches));
}
