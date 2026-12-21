using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using SonyPkg.Core.Nfsb;

namespace SonyPkg.Core.Reading;

internal static class PakReader
{
    private const int ExtendedHeaderSize = 64;

    public static (PakEntry Entry, ReadOnlyMemory<byte> Payload) Read(Stream file)
    {
        var offset = file.Position;
        Span<byte> metadata = stackalloc byte[PakEntry.RecordHeaderSize];
        if (file.Length - offset < metadata.Length)
            throw new InvalidDataException($"Incomplete PAK header at 0x{offset:X}.");

        file.ReadExactly(metadata);
        if (metadata[..4].ContainsAnyExceptInRange((byte)' ', (byte)'~'))
            throw new InvalidDataException($"Invalid PAK tag at 0x{offset:X}.");

        var tag = Encoding.ASCII.GetString(metadata[..4]);
        var flags = BinaryPrimitives.ReadUInt32LittleEndian(metadata[4..8]);
        var bodySize = BinaryPrimitives.ReadUInt32LittleEndian(metadata[8..]);
        var length = PakEntry.DigestHeaderSize + (long)bodySize;
        if (length > file.Length - file.Position || length > Array.MaxLength)
            throw new InvalidDataException($"Invalid length for PAK '{tag}' at 0x{offset:X}.");

        var region = new byte[(int)length];
        file.ReadExactly(region);
        var encrypted = (flags & 1) != 0;
        var decoded = PackageCrypto.Decode(encrypted ? region : region.AsSpan(0, PakEntry.DigestHeaderSize));
        if (!decoded.AsSpan(0, 16).SequenceEqual("reserved mtk inc"u8))
            throw new InvalidDataException($"Invalid PAK digest header at 0x{offset:X}.");

        var body = (encrypted ? decoded : region).AsMemory(PakEntry.DigestHeaderSize);
        var hashValid = decoded.AsSpan(16, 32).SequenceEqual(SHA256.HashData(body.Span));
        var otaId = ReadOtaId(body.Span);
        var payload = otaId is null ? body : body[ExtendedHeaderSize..];
        var entry = new PakEntry(tag, offset, flags, body.Length, payload.Length, otaId, hashValid,
            NfsbVerifier.Inspect(payload.Span));
        return (entry, payload);
    }

    private static string? ReadOtaId(ReadOnlySpan<byte> body)
    {
        if (!body.StartsWith("iMtK8"u8))
            return null;
        if (body.Length < ExtendedHeaderSize)
            throw new InvalidDataException("Incomplete PAK extended header.");

        var length = BinaryPrimitives.ReadUInt32LittleEndian(body[8..12]);
        var id = body[12..ExtendedHeaderSize];
        return Encoding.ASCII.GetString(id[..(int)Math.Min(length, (uint)id.Length)]).TrimEnd('\0');
    }
}
