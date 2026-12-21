using System.Globalization;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace SonyPkg.Core.Manifests;

internal static class ManifestParser
{
    public static PackageManifest? Parse(ReadOnlySpan<byte> payload, IReadOnlyList<PakEntry> paks)
    {
        // The fixed-size ixml record can have padding after the closing tag.
        var end = payload.LastIndexOf("</ROOT>"u8);
        if (end < 0)
            return null;

        XElement root;
        try
        {
            root = XElement.Parse(Encoding.UTF8.GetString(payload[..(end + "</ROOT>"u8.Length)]));
        }
        catch (XmlException)
        {
            return null;
        }

        var systemInfo = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var field in root.Elements("SYS_INFO").Elements())
            systemInfo[field.Name.LocalName] = field.Value.Trim();

        var images = root.Elements("SW_INFO").Elements("SW")
            .Select(element => ReadImage(element, paks))
            .ToArray();
        return new PackageManifest(systemInfo, images);
    }

    private static SoftwareImage ReadImage(XElement element, IReadOnlyList<PakEntry> paks)
    {
        string Text(string name) => element.Element(name)?.Value.Trim() ?? "";
        long? Number(string name) =>
            long.TryParse(Text(name), NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : null;

        var tag = Text("TAG");
        // OFFSET is relative to the layout in the manifest. Match by TAG
        // because the PAK can sit at a different offset in the .pkg file.
        var pak = paks.FirstOrDefault(entry => entry.Tag == tag);
        return new SoftwareImage(
            Tag: tag,
            Name: Text("NAME"),
            FileName: Text("FILE_NAME"),
            Version: Text("VER"),
            Partitions: new[] { Text("PATH"), Text("PATH2") }.Where(path => path.Length > 0).ToArray(),
            DeclaredSize: Number("SIZE"),
            LogicalOffset: Number("OFFSET"),
            Checksum: Text("CHECKSUM"),
            PakRecordSize: pak?.RecordSize);
    }
}
