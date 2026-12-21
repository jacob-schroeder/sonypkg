using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace SonyPkg.Core.Nfsb;

/// <summary>Reads the NFSB metadata and checks the filesystem and its own signature.</summary>
internal static class NfsbVerifier
{
    private const int NfsbHeaderSize = 0x1000;

    public static NfsbImage? Inspect(ReadOnlySpan<byte> payload)
    {
        if (payload.Length < NfsbHeaderSize || !payload[..4].SequenceEqual("NFSB"u8))
        {
            return null;
        }
        var h = payload[..NfsbHeaderSize];
        var header = new NfsbHeader(
            FileSystemOffset: ReadBe32(h, 6) * 512,
            FileSystemSize: ReadBe32(h, 10) * 512,
            HashTreeSize: ReadLe32(h, 14) * 512,
            DataBlocks: ReadBe32(h, 18),
            DataBlockSize: ReadBe32(h, 22),
            HashAlgorithm: Encoding.ASCII.GetString(h[26..42]).TrimEnd('\0'),
            HashBlockSize: ReadBe32(h, 42),
            SaltHex: Encoding.ASCII.GetString(h[46..110]).TrimEnd('\0'),
            RootHashHex: Encoding.ASCII.GetString(h[111..175]).TrimEnd('\0'),
            Signature: h[176..432].ToArray());

        if (header.FileSystemSize < 4096 || (long)header.FileSystemOffset + header.FileSystemSize > payload.Length)
            throw new InvalidDataException("NFSB filesystem size or offset is outside the supported range.");

        var isSquashFs = payload[(int)header.FileSystemOffset..].StartsWith("hsqs"u8);
        return new NfsbImage(header, isSquashFs, Verify(header, payload));
    }

    /// <summary>Rebuild the verity tree from the filesystem image and compare
    /// root hash, data-block count and stored hash-tree tail; verify the RSA sig.</summary>
    private static NfsbVerification Verify(NfsbHeader nfsb, ReadOnlySpan<byte> payload)
    {
        var details = new List<string>();
        var salt = Convert.FromHexString(nfsb.SaltHex);
        var fs = payload[(int)nfsb.FileSystemOffset..(int)(nfsb.FileSystemOffset + nfsb.FileSystemSize)];
        var dblocks = fs.Length / 4096;
        var blocksOk = dblocks == nfsb.DataBlocks;
        details.Add(blocksOk ? "data_blocks match" : $"data_blocks MISMATCH (image {dblocks} vs header {nfsb.DataBlocks})");

        // level 0: leaf hashes over 4096-byte data blocks
        var blocks = new List<byte[]> { PackLevels(LeafHashes(fs, salt)) };
        var levels = VerityLevels(dblocks);
        for (var level = 1; level < levels; level++)
        {
            var prev = blocks[^1];
            blocks.Add(PackLevels(LeafHashes(prev, salt)));
        }
        var root = SHA256.HashData(Concat(salt, blocks[^1], 4096));
        var rootOk = Convert.ToHexString(root).Equals(nfsb.RootHashHex, StringComparison.OrdinalIgnoreCase);
        details.Add(rootOk ? "root hash match" : "root hash MISMATCH");

        // device tail = levels stored top-first, each 4096-aligned
        var tail = new byte[blocks.Sum(b => b.Length)];
        var pos = 0;
        for (var i = blocks.Count - 1; i >= 0; i--)
        {
            blocks[i].CopyTo(tail, pos);
            pos += blocks[i].Length;
        }
        var storedTail = payload[(int)(nfsb.FileSystemOffset + nfsb.FileSystemSize)..];
        var tailOk = storedTail.SequenceEqual(tail);
        details.Add(tailOk ? "verity tail match" : $"verity tail MISMATCH (stored {storedTail.Length} vs rebuilt {tail.Length} bytes)");

        // Verify the signature over the NFSB header.
        bool? rsaOk = null;
        if (nfsb.Signature.Span.ContainsAnyExcept((byte)0))
        {
            var digest = SHA256.HashData(payload[..176]);
            var sigInt = new BigInteger(nfsb.Signature.Span, isUnsigned: true, isBigEndian: true);
            var keys = Keys.KeyFile.Current;
            rsaOk = BigInteger.ModPow(sigInt, keys.NfsbExponent, keys.NfsbModulus)
                .Equals(new BigInteger(digest, isUnsigned: true, isBigEndian: true));
            details.Add(rsaOk == true ? "RSA signature valid" : "RSA signature INVALID/STALE");
        }
        else
        {
            details.Add("no RSA signature");
        }

        return new NfsbVerification(rootOk, blocksOk, tailOk, rsaOk, string.Join("; ", details));
    }

    private static List<byte[]> LeafHashes(ReadOnlySpan<byte> data, byte[] salt)
    {
        var result = new List<byte[]>(data.Length / 4096);
        var buffer = new byte[4096 + salt.Length];
        salt.CopyTo(buffer, 0);
        for (var i = 0; i < data.Length; i += 4096)
        {
            data.Slice(i, Math.Min(4096, data.Length - i)).CopyTo(buffer.AsSpan(salt.Length));
            result.Add(SHA256.HashData(buffer));
        }
        return result;
    }

    /// <summary>Pack 32-byte hashes into 4096-byte blocks (128 nodes each, zero-padded).</summary>
    private static byte[] PackLevels(List<byte[]> hashes)
    {
        var blocks = (hashes.Count + 127) / 128;
        var output = new byte[blocks * 4096];
        for (var i = 0; i < hashes.Count; i++)
        {
            hashes[i].CopyTo(output, i * 32);
        }
        return output;
    }

    /// <summary>Kernel dm-verity level count: while ((dblocks-1) &gt;&gt; (7*L)) L++.</summary>
    private static int VerityLevels(long dblocks)
    {
        var levels = 0;
        while ((dblocks - 1) >> (7 * levels) != 0)
        {
            levels++;
        }
        return levels;
    }

    private static byte[] Concat(byte[] salt, byte[] data, int dataLen)
    {
        var buffer = new byte[salt.Length + dataLen];
        salt.CopyTo(buffer, 0);
        data.AsSpan(0, dataLen).CopyTo(buffer.AsSpan(salt.Length));
        return buffer;
    }

    private static uint ReadBe32(ReadOnlySpan<byte> bytes, int offset) =>
        BinaryPrimitives.ReadUInt32BigEndian(bytes[offset..]);

    private static uint ReadLe32(ReadOnlySpan<byte> bytes, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(bytes[offset..]);
}
