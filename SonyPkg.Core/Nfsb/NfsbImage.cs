namespace SonyPkg.Core.Nfsb;

public sealed record NfsbImage(NfsbHeader Header, bool IsSquashFs, NfsbVerification Verification);
