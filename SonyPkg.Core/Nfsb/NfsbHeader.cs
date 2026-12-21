namespace SonyPkg.Core.Nfsb;

public sealed record NfsbHeader(
    uint FileSystemOffset,
    uint FileSystemSize,
    uint HashTreeSize,
    uint DataBlocks,
    uint DataBlockSize,
    string HashAlgorithm,
    uint HashBlockSize,
    string SaltHex,
    string RootHashHex,
    ReadOnlyMemory<byte> Signature);
