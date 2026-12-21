namespace SonyPkg.Core.Nfsb;

/// <summary>RsaOk is null when the image has no signature.</summary>
public sealed record NfsbVerification(bool RootOk, bool BlocksOk, bool TailOk, bool? RsaOk, string Detail)
{
    public bool Passed => RootOk && BlocksOk && TailOk && RsaOk is not false;
}
