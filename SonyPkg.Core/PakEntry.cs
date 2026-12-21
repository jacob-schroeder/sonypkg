using SonyPkg.Core.Nfsb;

namespace SonyPkg.Core;

public sealed record PakEntry(
    string Tag,
    long Offset,
    uint Flags,
    int BodySize,
    int PayloadSize,
    string? OtaId,
    bool BodyHashValid,
    NfsbImage? FileSystem)
{
    internal const int RecordHeaderSize = 12;
    internal const int DigestHeaderSize = 48;
    public long RecordSize => RecordHeaderSize + DigestHeaderSize + (long)BodySize;
    public bool IsEncrypted => (Flags & 1) != 0;
}
