using SonyPkg.Core.Manifests;
using SonyPkg.Core.Reading;

namespace SonyPkg.Core;

/// <summary>Inspects a Sony BRAVIA DLM V2 package one PAK at a time.</summary>
public static class PackageReader
{
    public static FirmwarePackage Read(string path)
    {
        using var file = File.OpenRead(path);
        var fileSize = file.Length;
        if (fileSize < PackageHeader.Size)
            throw new InvalidDataException($"Incomplete DLM V2 header. Expected {PackageHeader.Size} bytes, got {fileSize}.");

        Span<byte> encodedHeader = stackalloc byte[PackageHeader.Size];
        file.ReadExactly(encodedHeader);
        var header = PackageHeader.Parse(PackageCrypto.Decode(encodedHeader));
        var warnings = new List<string>();
        var paks = new List<PakEntry>();
        ReadOnlyMemory<byte>? manifestBytes = null;

        while (file.Position < fileSize)
        {
            var (entry, payload) = PakReader.Read(file);
            paks.Add(entry);
            if (!entry.BodyHashValid)
                warnings.Add($"PAK '{entry.Tag}' at 0x{entry.Offset:X} has an invalid body digest.");

            if (entry.Tag == "ixml")
                manifestBytes ??= payload;
        }

        if (paks.Count == 0)
            warnings.Add("The package contains no PAK records.");

        // The signature digest covers every byte from the header end to EOF; re-stream it.
        file.Seek(PackageHeader.Size, SeekOrigin.Begin);
        var fileSignature = FileSignatureVerifier.Verify(encodedHeader, file);
        if (!fileSignature.Verified)
        {
            warnings.Add($"Main-header signature is {fileSignature.Status.ToLowerInvariant()}: stored digest " +
                         $"{Convert.ToHexString(fileSignature.StoredDigest.ToArray())}, computed digest " +
                         $"{Convert.ToHexString(fileSignature.ComputedDigest.ToArray())}.");
        }

        // The manifest can describe records that follow it, so resolve sizes after reading the chain.
        PackageManifest? manifest = null;
        if (manifestBytes is { } xml)
        {
            manifest = ManifestParser.Parse(xml.Span, paks);
            if (manifest is null)
                warnings.Add("The ixml manifest could not be parsed.");
        }

        return new FirmwarePackage(header, fileSize, paks, manifest, warnings, fileSignature);
    }
}
