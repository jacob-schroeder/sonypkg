namespace SonyPkg.Core.Nfsb;

public sealed record NfsbVerification(bool RootOk, bool BlocksOk, bool TailOk, bool? RsaOk, string Detail)
{
    // RsaOk is null for an unsigned image and false for a bad signature.
    public bool Passed => RootOk && BlocksOk && TailOk && RsaOk is not false;
}
