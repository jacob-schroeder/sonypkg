namespace SonyPkg.Core.Manifests;

public sealed record SoftwareImage(
    string Tag,
    string Name,
    string FileName,
    string Version,
    IReadOnlyList<string> Partitions,
    long? DeclaredSize,
    long? LogicalOffset,
    string Checksum,
    long? PakRecordSize)
{
    // The manifest counts both PAK headers, which add 60 bytes to the body size.
    public bool SizeMatches => DeclaredSize.HasValue && DeclaredSize == PakRecordSize;
}
