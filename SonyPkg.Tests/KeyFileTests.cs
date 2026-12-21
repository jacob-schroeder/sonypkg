using System.Security.Cryptography;
using System.Text.Json;
using SonyPkg.Keys;
using Xunit;

namespace SonyPkg.Tests;

// Keep the test process independent of any local key file or inherited setting.
public sealed class SyntheticKeyFile : IDisposable
{
    private const string Variable = "SONYPKG_KEYS_FILE";
    private readonly string? _previous = Environment.GetEnvironmentVariable(Variable);
    private readonly string _path = Path.GetTempFileName();

    public SyntheticKeyFile()
    {
        File.WriteAllText(_path, JsonSerializer.Serialize(new
        {
            packageKey = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)),
            packageIv = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)),
            nfsbModulus = new string('F', 256),
            nfsbExponent = 65537
        }));
        Environment.SetEnvironmentVariable(Variable, _path);
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable(Variable, _previous);
        File.Delete(_path);
    }
}

public sealed class KeyFileTests
{
    [Fact]
    public void MissingFile_ExplainsHowToConfigureIt()
    {
        var error = Assert.Throws<InvalidDataException>(() => KeyFile.Load(null));
        Assert.Contains("SONYPKG_KEYS_FILE", error.Message);
    }

    [Theory]
    [InlineData("{sensitive-input")]
    [InlineData("{\"packageKey\":\"sensitive-input\"}")]
    [InlineData("{\"packageKey\":\"sensitive-input\",\"packageKey\":null}")]
    public void InvalidFile_DoesNotEchoContents(string json)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, json);
            var error = Assert.Throws<InvalidDataException>(() => KeyFile.Load(path));
            Assert.DoesNotContain("sensitive-input", error.ToString());
        }
        finally
        {
            File.Delete(path);
        }
    }
}
