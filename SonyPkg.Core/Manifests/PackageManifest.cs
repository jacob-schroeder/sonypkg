namespace SonyPkg.Core.Manifests;

/// <summary>System information and software images listed in the ixml PAK.</summary>
public sealed record PackageManifest(
    IReadOnlyDictionary<string, string> SystemInfo,
    IReadOnlyList<SoftwareImage> Images);
