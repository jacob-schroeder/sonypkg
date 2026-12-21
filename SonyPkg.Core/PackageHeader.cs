using System.Buffers.Binary;
using System.Text;

namespace SonyPkg.Core;

/// <summary>
/// The DLM V2 file header (DEFAULT_CODE_FILE_HDR_T in gpl/uboot/x_inc/u_dlm.h).
/// Build time has no confirmed epoch. The file signature is preserved as parsed
/// (a single-chain decode of the header); the stored field is really its own CBC
/// stream — verification lives in Reading/FileSignatureVerifier, see
/// notes/signature-0x70-SOLVED.md.
/// </summary>
public sealed record PackageHeader(
    string VendorId,
    string Magic,
    string Version,
    uint BuildTimeRaw,
    uint DeclaredFileSize,
    ReadOnlyMemory<byte> ControlBytes,
    string Model,
    ReadOnlyMemory<byte> FileSignature)
{
    public const int Size = 0x170;

    /// <summary>Reads the header from already decoded bytes.</summary>
    public static PackageHeader Parse(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < Size)
            throw new InvalidDataException($"Incomplete DLM V2 header. Expected {Size} bytes, got {bytes.Length}.");

        if (!bytes[..4].SequenceEqual("Sony"u8) || !bytes[4..12].SequenceEqual("#DH@FiRm"u8))
            throw new InvalidDataException("Expected a Sony package with #DH@FiRm magic.");

        return new PackageHeader(
            VendorId: ReadText(bytes[..0x04]),
            Magic: ReadText(bytes[0x04..0x0C]),
            Version: ReadText(bytes[0x0C..0x44]),
            BuildTimeRaw: BinaryPrimitives.ReadUInt32LittleEndian(bytes[0x44..0x48]),
            DeclaredFileSize: BinaryPrimitives.ReadUInt32LittleEndian(bytes[0x48..0x4C]),
            ControlBytes: bytes[0x4C..0x50].ToArray(),
            Model: ReadText(bytes[0x50..0x70]),
            FileSignature: bytes[0x70..Size].ToArray());
    }

    private static string ReadText(ReadOnlySpan<byte> field)
    {
        var terminator = field.IndexOf((byte)0);
        return Encoding.ASCII.GetString(terminator < 0 ? field : field[..terminator]);
    }
}
