namespace BtcSharp.Transactions;

/// <summary>
/// Specifies which parts of a transaction are covered by a signature.
/// </summary>
public enum SigHashType : uint
{
    /// <summary>Sign all inputs and all outputs (default).</summary>
    All = 0x01,

    /// <summary>Sign all inputs, no outputs (allows anyone to modify outputs).</summary>
    None = 0x02,

    /// <summary>Sign all inputs and only the output at the same index as the input.</summary>
    Single = 0x03,

    /// <summary>
    /// Flag that can be combined with All/None/Single.
    /// When set, only this input is signed (other inputs can be modified by anyone).
    /// </summary>
    AnyoneCanPay = 0x80,

    /// <summary>SIGHASH_ALL | SIGHASH_ANYONECANPAY</summary>
    AllAnyoneCanPay = All | AnyoneCanPay,

    /// <summary>SIGHASH_NONE | SIGHASH_ANYONECANPAY</summary>
    NoneAnyoneCanPay = None | AnyoneCanPay,

    /// <summary>SIGHASH_SINGLE | SIGHASH_ANYONECANPAY</summary>
    SingleAnyoneCanPay = Single | AnyoneCanPay,

    /// <summary>Default sighash type for Taproot key path spending (0x00 means SIGHASH_ALL).</summary>
    Default = 0x00,
}

