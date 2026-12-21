namespace SonyPkg.Core.Manifests;

public sealed record PackageManifest(
    IReadOnlyDictionary<string, string> SystemInfo,
    IReadOnlyList<SoftwareImage> Images);
