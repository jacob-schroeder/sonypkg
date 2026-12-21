# SonyPkg

SonyPkg inspects DLM V2 firmware packages for the Sony BRAVIA KD-55X720E.
The project uses .NET 11 and C# 15.
Open [SonyPkg.slnx](SonyPkg.slnx) in Rider or Visual Studio to see the whole solution.

## Build and test

Use the .NET 11 SDK from this directory. The build and tests need no
firmware or private files. Tests generate their own synthetic inputs.

```sh
dotnet build SonyPkg.slnx
dotnet test SonyPkg.slnx
```

## Local configuration

Package inspection requires your own key file. For a source build, save it as
`SonyPkg.Keys/keys.local.json`. For a standalone build or a different location,
set `SONYPKG_KEYS_FILE` to the absolute path of the file. This setting takes
precedence over the source tree. The program reads the file on first use.

The JSON object has four required fields. Use hexadecimal strings without
prefixes or separators for the byte values.

| Field | Format |
|---|---|
| `packageKey` | 32 hex characters |
| `packageIv` | 32 hex characters |
| `nfsbModulus` | 256 hex characters in big-endian order |
| `nfsbExponent` | JSON integer |

The file contains plaintext secrets. Restrict access to your account.
Git ignores the local file, and the project excludes it from build and
publish output. Share a clean Git checkout, never a zip of your working folder.

```sh
dotnet run --project SonyPkgInspector -- /path/to/firmware.pkg
```

## Projects

| Project | Responsibility | Start here |
|---|---|---|
| SonyPkg.Keys | Load and validate the local configuration at runtime | [KeyFile.cs](SonyPkg.Keys/KeyFile.cs) |
| SonyPkg.Core | Read package metadata and perform checks, one PAK at a time | [PackageReader.cs](SonyPkg.Core/PackageReader.cs) |
| SonyPkgInspector | Handle arguments and print the report with the `sonypkg` executable | [Program.cs](SonyPkgInspector/Program.cs) and [ReportWriter.cs](SonyPkgInspector/ReportWriter.cs) |
| SonyPkg.Tests | Check header offsets, field lengths and summary results with xUnit | [PackageHeaderTests.cs](SonyPkg.Tests/PackageHeaderTests.cs) and [FirmwarePackageTests.cs](SonyPkg.Tests/FirmwarePackageTests.cs) |

The library groups PAK reading under [Reading](SonyPkg.Core/Reading/),
XML system information and images under [Manifests](SonyPkg.Core/Manifests/),
and filesystem checks under [Nfsb](SonyPkg.Core/Nfsb/).
The console uses the `SonyPkg.Cli` namespace. All projects share
[Directory.Build.props](Directory.Build.props).

## Interpreting the report

- The [package header](SonyPkg.Core/PackageHeader.cs) has a 56-byte build
  version, a separate raw build time at `0x44`, four control bytes at `0x4C`,
  and a 32-byte model field at `0x50`.
- The library preserves the complete **256-byte file signature** at
  `[0x70, 0x170)` and **verifies** it. On disk the field stores
  `AES-128-CBC(SHA-256(target) || 224 zero bytes)` as its own CBC stream from
  the package IV (the chain restarts at `0x70`), where the target is the whole
  file with the signature field zeroed and the 112-byte header prefix left in
  its on-disk (encrypted) form.
- Each PAK has a physical file offset and a SHA-256 digest of its body.
  Manifest offsets use a different logical layout. The size check compares
  the declared image size with the full PAK record, including 60 header bytes.
- NFSB checks cover the filesystem root hash, data block count, hash tree
  and any present filesystem signature. The filesystem signature and the
  package signature are separate fields.

Exit code `0` means all performed checks passed. A warning, failed check,
or invalid input returns `1`. A missing file returns `2`.

## Local sample results

| Firmware | Package | PAK digests | Manifest sizes | NFSB images |
|---|---|---:|---:|---:|
| v4.537 | `00200301_11B90000.pkg` | 9/9 | 8/8 | 2/2 |
| v4.931 | `00200301_13430000.pkg` | 11/11 | 9/9 | 3/3 |
