namespace SonyPkg.Core.Manifests;

/// <summary>Manifest offsets use the logical layout and can differ from physical PAK offsets.</summary>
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
    public bool SizeMatches => DeclaredSize.HasValue && DeclaredSize == PakRecordSize;
}
