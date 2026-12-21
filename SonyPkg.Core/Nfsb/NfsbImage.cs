namespace SonyPkg.Core.Nfsb;

/// <summary>A filesystem embedded in a PAK. Its signature is separate from the package signature.</summary>
public sealed record NfsbImage(NfsbHeader Header, bool IsSquashFs, NfsbVerification Verification);
