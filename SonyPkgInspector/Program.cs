using SonyPkg.Core;

namespace SonyPkg.Cli;

internal static class Program
{
    public static int Main(string[] args)
    {
        if (args is ["--help" or "-h"])
        {
            Console.WriteLine("Usage: sonypkg [path-to.pkg]");
            Console.WriteLine("With no path, inspect the v4.931 sample in official_fw.");
            return 0;
        }

        if (args.Length > 1 || args is [""])
        {
            Console.Error.WriteLine("Usage: sonypkg [path-to.pkg]");
            return 1;
        }

        var path = args.Length == 0 ? DefaultPackagePath() : args[0];
        try
        {
            var package = PackageReader.Read(path);
            new ReportWriter(Console.Out).Write(path, package);
            return package.ChecksPassed ? 0 : 1;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            Console.Error.WriteLine($"error: file not found: {path}");
            return 2;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or FormatException)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 1;
        }
    }

    private static string DefaultPackagePath()
    {
        var sample = Path.Combine("official_fw", "00200301_13430000.pkg");
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory != null; directory = directory.Parent)
        {
            var candidate = Path.Combine(directory.FullName, sample);
            if (File.Exists(candidate))
                return candidate;
        }

        return Path.GetFullPath(sample);
    }
}
