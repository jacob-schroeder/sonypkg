# SonyPkg

I use SonyPkg to look inside firmware updates for my Sony BRAVIA KD-55X720E.
Give it the DLM V2 `.pkg` file from Sony's update ZIP and it'll list the
images inside, compare their sizes with the manifest and check the package
for errors. It opens the file read-only and doesn't connect to the TV.

Here's what I get with the two versions I've checked so far.

| Firmware | File | PAK digests | Image sizes | NFSB filesystems |
|---|---|---:|---:|---:|
| 4.537 | `00200301_11B90000.pkg` | 9/9 | 8/8 | 2/2 |
| 4.931 | `00200301_13430000.pkg` | 11/11 | 9/9 | 3/3 |

The different counts are expected. For example, 4.931 has 11 PAK records
but only nine images listed in the manifest, so there are nine sizes to check.

## Running it

You'll need the .NET 11 SDK. If you just want to explore the code, you can
build the solution and run the tests without a firmware file or keys.
The tests make their own sample data.

```sh
dotnet build SonyPkg.slnx
dotnet test SonyPkg.slnx
```

To inspect a package, you'll need your own [key file](#key-file). Extract
the ZIP and pass the path to the `.pkg` inside it.

```sh
dotnet run --project SonyPkgInspector -- /path/to/00200301_13430000.pkg
```

If you leave out the path, the inspector looks for
`official_fw/00200301_13430000.pkg` starting at the executable and working
up the directory tree. It tries the current working directory last.

## Key file

When running from a checkout, save your file as
`SonyPkg.Keys/keys.local.json`. You can also set `SONYPKG_KEYS_FILE` to
an absolute path. That setting takes priority, even if the path is wrong.
Use it if you're running the published executable outside the checkout.

[KeyFile.cs](SonyPkg.Keys/KeyFile.cs) reads a single JSON object with four
fields. Write the hex strings without spaces or a `0x` prefix.

| Field | Value |
|---|---|
| `packageKey` | 32 hex characters |
| `packageIv` | 32 hex characters |
| `nfsbModulus` | 256 hex characters, big-endian |
| `nfsbExponent` | Odd integer greater than 1 |

The file holds plaintext keys. Keep it private. Git ignores the default
file and the build leaves it out of the output, but zipping your working
directory can still include it.

## Reading the report

Start with the summary at the bottom. If you're comparing the report with
a hex dump, there are a few places where the numbers can look off.

- **Offsets.** The PAK table gives the byte position in the `.pkg` file.
  The manifest has its own layout. Follow the tag to find the same image
  in both tables.
- **Sizes.** The manifest counts the entire PAK record, including 60 bytes
  of headers. If `BODY` is 64 bytes larger than `PAYLOAD`, those extra bytes
  are the optional OTA header.
- **Build time.** I haven't confirmed which date Sony counts from, so the
  report shows the four bytes at `0x44` as a hexadecimal number.
- **Signatures.** The file signature covers the package. An NFSB image can
  also have its own signature. An unsigned image can still pass its block
  count, root hash and hash tree checks.

The inspector exits with `0` when all checks pass. A warning, a failed check
or invalid input gives `1`. A missing package or directory gives `2`.

## Finding your way around the source

To follow a package from the first byte, start with
[PackageReader.Read](SonyPkg.Core/PackageReader.cs). If you're trying to
trace a line of output back to the check that produced it, start at the
other end in [ReportWriter.cs](SonyPkgInspector/ReportWriter.cs).
[FirmwarePackage.ChecksPassed](SonyPkg.Core/FirmwarePackage.cs) decides
whether the whole run passed.
