namespace BtcSharp.Transactions;

/// <summary>
/// Extension methods for <see cref="SigHashType"/>.
/// </summary>
internal static class SigHashTypeExtensions
{
    /// <summary>Gets the base type (lower 5 bits), stripping AnyoneCanPay.</summary>
    public static SigHashType BaseType(this SigHashType type) => (SigHashType)((uint)type & 0x1f);

    /// <summary>Whether AnyoneCanPay flag is set.</summary>
    public static bool IsAnyoneCanPay(this SigHashType type) => ((uint)type & 0x80) != 0;
}

