using SonyPkg.Core.Manifests;
using SonyPkg.Core.Reading;

namespace SonyPkg.Core;

/// <summary>Read-only inspection results. Image payloads are not retained.</summary>
public sealed record FirmwarePackage(
    PackageHeader Header,
    long FileSize,
    IReadOnlyList<PakEntry> Paks,
    PackageManifest? Manifest,
    IReadOnlyList<string> Warnings,
    FileSignatureVerification? FileSignature = null)
{
    public bool FileSizeMatches => Header.DeclaredFileSize == FileSize;

    /// <summary>Covers every check the inspector performs, including the DLM main-header signature.</summary>
    public bool ChecksPassed =>
        Warnings.Count == 0 && FileSizeMatches && Paks.Count > 0 &&
        FileSignature?.Verified == true &&
        Paks.All(pak => pak.BodyHashValid && pak.FileSystem?.Verification.Passed is not false) &&
        (Manifest is null || Manifest.Images.All(image => image.SizeMatches));
}
