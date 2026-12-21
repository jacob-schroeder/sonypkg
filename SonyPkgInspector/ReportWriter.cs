using SonyPkg.Core;
using SonyPkg.Core.Manifests;
using SonyPkg.Core.Reading;

namespace SonyPkg.Cli;

internal sealed class ReportWriter(TextWriter output)
{
    public void Write(string path, FirmwarePackage package)
    {
        output.WriteLine("Sony BRAVIA firmware package inspector");
        output.WriteLine(new string('=', 78));
        output.WriteLine($"File      : {path}");
        output.WriteLine($"File size : {package.FileSize:N0} bytes");
        output.WriteLine();

        WriteHeader(package);
        WritePaks(package.Paks);
        if (package.Manifest is { } manifest)
            WriteManifest(manifest);

        var images = package.Paks.Where(pak => pak.FileSystem != null).ToArray();
        if (images.Length > 0)
            WriteFileSystems(images);
        WriteSummary(package, images);
    }

    private void WriteHeader(FirmwarePackage package)
    {
        var header = package.Header;
        Section($"PACKAGE HEADER (DLM V2, 0x{PackageHeader.Size:X} bytes)");
        output.WriteLine($"  Vendor ID      : {header.VendorId}");
        output.WriteLine($"  Magic          : {header.Magic}");
        output.WriteLine($"  Build version  : {header.Version}");
        output.WriteLine($"  Build time     : 0x{header.BuildTimeRaw:X8} (raw)");
        output.WriteLine($"  Declared size  : {header.DeclaredFileSize:N0} bytes ({(package.FileSizeMatches ? "matches file" : "MISMATCH")})");
        output.WriteLine($"  Control bytes  : {BitConverter.ToString(header.ControlBytes.ToArray()).Replace('-', ' ')}");
        output.WriteLine($"  Model          : {header.Model}");
        WriteSignature(package.FileSignature);
        output.WriteLine();
    }

    private void WriteSignature(FileSignatureVerification? verification)
    {
        if (verification is null)
        {
            output.WriteLine("  File signature : not verified");
            return;
        }

        output.WriteLine($"  File signature : {verification.Status}");
        output.WriteLine($"    Stored digest   : {Convert.ToHexString(verification.StoredDigest.ToArray())}");
        if (!verification.Verified)
            output.WriteLine($"    Computed digest : {Convert.ToHexString(verification.ComputedDigest.ToArray())}");
        output.WriteLine("    Scheme          : SHA-256 over the file with the 256-byte field");
        output.WriteLine("                      zeroed; field stored AES-128-CBC-wrapped,");
        output.WriteLine("                      fresh CBC chain at 0x70 (see notes/signature-0x70-SOLVED.md)");
    }

    private void WritePaks(IReadOnlyList<PakEntry> paks)
    {
        Section($"PAK CHAIN ({paks.Count} PAKs, starting at 0x{PackageHeader.Size:X})");
        const string columns = "  {0,-4} {1,-10} {2,-5} {3,-9} {4,12} {5,12} {6,-8} {7,-6} {8}";
        output.WriteLine(columns, "#", "OFFSET", "TAG", "ENCRYPT", "BODY", "PAYLOAD", "OTA ID", "SHA256", "NFSB");
        foreach (var (index, pak) in paks.Index())
        {
            var fs = pak.FileSystem;
            var description = fs is null ? "-" :
                $"dm-verity [{fs.Header.DataBlocks:N0} blk{(fs.IsSquashFs ? ", hsqs" : "")}]";
            output.WriteLine(columns, index, $"0x{pak.Offset:X}", pak.Tag, pak.IsEncrypted ? "AES" : "raw",
                pak.BodySize.ToString("N0"), pak.PayloadSize.ToString("N0"), pak.OtaId ?? "-",
                pak.BodyHashValid ? "OK" : "BAD", description);
        }
        output.WriteLine();
    }

    private void WriteManifest(PackageManifest manifest)
    {
        Section("MANIFEST (ixml)");
        foreach (var (name, value) in manifest.SystemInfo)
            output.WriteLine($"  {name,-17}: {value}");

        output.WriteLine();
        output.WriteLine("  Software images (logical offsets)");
        const string columns = "  {0,-6} {1,-20} {2,-10} {3,12} {4,12} {5,-12} {6}";
        output.WriteLine(columns, "TAG", "NAME", "FILE", "SIZE", "OFFSET", "PARTITION", "SIZE-CHECK");
        foreach (var image in manifest.Images)
        {
            var check = image.PakRecordSize switch
            {
                null => "no PAK",
                _ when image.SizeMatches => "OK",
                var size => $"MISMATCH (PAK {size:N0})"
            };
            output.WriteLine(columns, image.Tag, image.Name, image.FileName, image.DeclaredSize,
                image.LogicalOffset, string.Join(',', image.Partitions), check);
        }
        output.WriteLine();
    }

    private void WriteFileSystems(IReadOnlyList<PakEntry> images)
    {
        Section($"NFSB / dm-verity IMAGES ({images.Count})");
        foreach (var pak in images)
        {
            var image = pak.FileSystem!;
            var header = image.Header;
            output.WriteLine($"  PAK '{pak.Tag}':");
            output.WriteLine($"    FS offset    : {header.FileSystemOffset:N0}");
            output.WriteLine($"    FS size      : {header.FileSystemSize:N0} bytes");
            output.WriteLine($"    Data blocks  : {header.DataBlocks:N0} x {header.DataBlockSize:N0} B");
            output.WriteLine($"    Hash         : {header.HashAlgorithm} / {header.HashBlockSize:N0} B blocks");
            output.WriteLine($"    Salt         : {header.SaltHex}");
            output.WriteLine($"    Root hash    : {header.RootHashHex}");
            output.WriteLine($"    Verification : {(image.Verification.Passed ? "PASS" : "FAIL")} — {image.Verification.Detail}");
        }
        output.WriteLine();
    }

    private void WriteSummary(FirmwarePackage package, IReadOnlyList<PakEntry> images)
    {
        Section("SUMMARY");
        var paks = package.Paks;
        output.WriteLine($"  PAKs                : {paks.Count}");
        output.WriteLine($"  PAK SHA-256 checks  : {paks.Count(p => p.BodyHashValid)}/{paks.Count} OK");
        if (package.Manifest is { } manifest)
            output.WriteLine($"  Manifest sizes      : {manifest.Images.Count(i => i.SizeMatches)}/{manifest.Images.Count} OK");
        if (images.Count > 0)
            output.WriteLine($"  NFSB verifications  : {images.Count(p => p.FileSystem!.Verification.Passed)}/{images.Count} PASS");
        output.WriteLine($"  File signature      : {(package.FileSignature is { Verified: true } ? "OK" : package.FileSignature is null ? "not verified" : "FAILED")}");
        output.WriteLine($"  Warnings            : {package.Warnings.Count}");
        foreach (var warning in package.Warnings)
            output.WriteLine($"    ! {warning}");

        output.WriteLine();
        output.WriteLine(package.ChecksPassed ? "RESULT: ALL PERFORMED CHECKS PASSED" : "RESULT: CHECKS FAILED");
    }

    private void Section(string title)
    {
        output.WriteLine(title);
        output.WriteLine(new string('-', title.Length));
    }
}
