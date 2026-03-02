using System.Buffers.Binary;
using BtcSharp.Cryptography;

namespace BtcSharp.Script;

/// <summary>
/// A fluent builder for constructing Bitcoin scripts.
/// </summary>
public sealed class ScriptBuilder
{
    private readonly MemoryStream _stream;

    /// <summary>
    /// Creates a new empty <see cref="ScriptBuilder"/>.
    /// </summary>
    public ScriptBuilder()
    {
        _stream = new MemoryStream();
    }

    /// <summary>
    /// Appends a single opcode to the script.
    /// </summary>
    /// <param name="opcode">The opcode to append.</param>
    /// <returns>This builder instance for chaining.</returns>
    public ScriptBuilder Op(Opcode opcode)
    {
        _stream.WriteByte((byte)opcode);
        return this;
    }

    /// <summary>
    /// Pushes data onto the stack using the minimal push encoding.
    /// </summary>
    /// <param name="data">The data to push.</param>
    /// <returns>This builder instance for chaining.</returns>
    /// <remarks>
    /// Encoding rules:
    /// <list type="bullet">
    /// <item>Empty data: OP_0</item>
    /// <item>Single byte 0x01-0x10: OP_1 through OP_16</item>
    /// <item>Single byte 0x81: OP_1NEGATE</item>
    /// <item>1-75 bytes: direct push (length byte + data)</item>
    /// <item>76-255 bytes: OP_PUSHDATA1 + 1-byte length + data</item>
    /// <item>256-65535 bytes: OP_PUSHDATA2 + 2-byte LE length + data</item>
    /// <item>Larger: OP_PUSHDATA4 + 4-byte LE length + data</item>
    /// </list>
    /// </remarks>
    public ScriptBuilder PushData(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0)
        {
            _stream.WriteByte((byte)Opcode.OP_0);
        }
        else if (data.Length == 1 && data[0] >= 1 && data[0] <= 16)
        {
            // Minimal encoding: use OP_1 .. OP_16
            _stream.WriteByte((byte)((byte)Opcode.OP_1 + data[0] - 1));
        }
        else if (data.Length == 1 && data[0] == 0x81)
        {
            // Minimal encoding: OP_1NEGATE
            _stream.WriteByte((byte)Opcode.OP_1NEGATE);
        }
        else if (data.Length <= 75)
        {
            // Direct push: length byte followed by data
            _stream.WriteByte((byte)data.Length);
            _stream.Write(data);
        }
        else if (data.Length <= 255)
        {
            // OP_PUSHDATA1 + 1-byte length + data
            _stream.WriteByte((byte)Opcode.OP_PUSHDATA1);
            _stream.WriteByte((byte)data.Length);
            _stream.Write(data);
        }
        else if (data.Length <= 65535)
        {
            // OP_PUSHDATA2 + 2-byte LE length + data
            _stream.WriteByte((byte)Opcode.OP_PUSHDATA2);
            Span<byte> lenBytes = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16LittleEndian(lenBytes, (ushort)data.Length);
            _stream.Write(lenBytes);
            _stream.Write(data);
        }
        else
        {
            // OP_PUSHDATA4 + 4-byte LE length + data
            _stream.WriteByte((byte)Opcode.OP_PUSHDATA4);
            Span<byte> lenBytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(lenBytes, (uint)data.Length);
            _stream.Write(lenBytes);
            _stream.Write(data);
        }

        return this;
    }

    /// <summary>
    /// Pushes data onto the stack using the minimal push encoding.
    /// </summary>
    /// <param name="data">The data to push.</param>
    /// <returns>This builder instance for chaining.</returns>
    public ScriptBuilder PushData(byte[] data)
    {
        return PushData(data.AsSpan());
    }

    /// <summary>
    /// Pushes a small integer onto the stack. Values 0-16 map to OP_0..OP_16,
    /// and -1 maps to OP_1NEGATE. Larger values are encoded as minimal script numbers.
    /// </summary>
    /// <param name="value">The integer value to push.</param>
    /// <returns>This builder instance for chaining.</returns>
    public ScriptBuilder PushNumber(long value)
    {
        if (value == -1)
        {
            _stream.WriteByte((byte)Opcode.OP_1NEGATE);
        }
        else if (value == 0)
        {
            _stream.WriteByte((byte)Opcode.OP_0);
        }
        else if (value >= 1 && value <= 16)
        {
            _stream.WriteByte((byte)((byte)Opcode.OP_1 + value - 1));
        }
        else
        {
            // Encode as a script number (little-endian with sign bit).
            byte[] encoded = EncodeScriptNumber(value);
            PushData(encoded.AsSpan());
        }

        return this;
    }

    /// <summary>
    /// Builds the final <see cref="Script"/> from the accumulated bytes.
    /// </summary>
    /// <returns>A new <see cref="Script"/> instance.</returns>
    public Script Build()
    {
        return new Script(_stream.ToArray());
    }

    // ── Standard script factories ───────────────────────────────────

    /// <summary>
    /// Creates a Pay-to-Public-Key-Hash (P2PKH) output script.
    /// Pattern: OP_DUP OP_HASH160 &lt;20-byte pubkey hash&gt; OP_EQUALVERIFY OP_CHECKSIG
    /// </summary>
    /// <param name="pubKeyHash20">The 20-byte public key hash (HASH160 of the public key).</param>
    /// <returns>The P2PKH script.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="pubKeyHash20"/> is not exactly 20 bytes.</exception>
    public static Script P2Pkh(ReadOnlySpan<byte> pubKeyHash20)
    {
        if (pubKeyHash20.Length != 20)
            throw new ArgumentException("Public key hash must be exactly 20 bytes.", nameof(pubKeyHash20));

        return new ScriptBuilder()
            .Op(Opcode.OP_DUP)
            .Op(Opcode.OP_HASH160)
            .PushBytes(pubKeyHash20)
            .Op(Opcode.OP_EQUALVERIFY)
            .Op(Opcode.OP_CHECKSIG)
            .Build();
    }

    /// <summary>
    /// Creates a Pay-to-Script-Hash (P2SH) output script.
    /// Pattern: OP_HASH160 &lt;20-byte script hash&gt; OP_EQUAL
    /// </summary>
    /// <param name="scriptHash20">The 20-byte script hash (HASH160 of the redeem script).</param>
    /// <returns>The P2SH script.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="scriptHash20"/> is not exactly 20 bytes.</exception>
    public static Script P2Sh(ReadOnlySpan<byte> scriptHash20)
    {
        if (scriptHash20.Length != 20)
            throw new ArgumentException("Script hash must be exactly 20 bytes.", nameof(scriptHash20));

        return new ScriptBuilder()
            .Op(Opcode.OP_HASH160)
            .PushBytes(scriptHash20)
            .Op(Opcode.OP_EQUAL)
            .Build();
    }

    /// <summary>
    /// Creates a Pay-to-Witness-Public-Key-Hash (P2WPKH) output script.
    /// Pattern: OP_0 &lt;20-byte pubkey hash&gt;
    /// </summary>
    /// <param name="pubKeyHash20">The 20-byte public key hash.</param>
    /// <returns>The P2WPKH script.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="pubKeyHash20"/> is not exactly 20 bytes.</exception>
    public static Script P2Wpkh(ReadOnlySpan<byte> pubKeyHash20)
    {
        if (pubKeyHash20.Length != 20)
            throw new ArgumentException("Public key hash must be exactly 20 bytes.", nameof(pubKeyHash20));

        return new ScriptBuilder()
            .Op(Opcode.OP_0)
            .PushBytes(pubKeyHash20)
            .Build();
    }

    /// <summary>
    /// Creates a Pay-to-Witness-Script-Hash (P2WSH) output script.
    /// Pattern: OP_0 &lt;32-byte script hash&gt;
    /// </summary>
    /// <param name="scriptHash32">The 32-byte witness script hash (SHA-256 of the witness script).</param>
    /// <returns>The P2WSH script.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="scriptHash32"/> is not exactly 32 bytes.</exception>
    public static Script P2Wsh(ReadOnlySpan<byte> scriptHash32)
    {
        if (scriptHash32.Length != 32)
            throw new ArgumentException("Script hash must be exactly 32 bytes.", nameof(scriptHash32));

        return new ScriptBuilder()
            .Op(Opcode.OP_0)
            .PushBytes(scriptHash32)
            .Build();
    }

    /// <summary>
    /// Creates a Pay-to-Taproot (P2TR) output script.
    /// Pattern: OP_1 &lt;32-byte output key&gt;
    /// </summary>
    /// <param name="outputKey32">The 32-byte x-only Taproot output key.</param>
    /// <returns>The P2TR script.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="outputKey32"/> is not exactly 32 bytes.</exception>
    public static Script P2Tr(ReadOnlySpan<byte> outputKey32)
    {
        if (outputKey32.Length != 32)
            throw new ArgumentException("Output key must be exactly 32 bytes.", nameof(outputKey32));

        return new ScriptBuilder()
            .Op(Opcode.OP_1)
            .PushBytes(outputKey32)
            .Build();
    }

    /// <summary>
    /// Creates an OP_RETURN (data carrier) output script.
    /// Pattern: OP_RETURN &lt;data&gt;
    /// </summary>
    /// <param name="data">The data to embed. Must be at most 80 bytes for standard relay policy.</param>
    /// <returns>The OP_RETURN script.</returns>
    public static Script OpReturn(ReadOnlySpan<byte> data)
    {
        var builder = new ScriptBuilder();
        builder.Op(Opcode.OP_RETURN);
        if (data.Length > 0)
            builder.PushData(data);
        return builder.Build();
    }

    /// <summary>
    /// Creates an M-of-N bare multisig output script.
    /// Pattern: OP_M &lt;pubkey1&gt; &lt;pubkey2&gt; ... &lt;pubkeyN&gt; OP_N OP_CHECKMULTISIG
    /// </summary>
    /// <param name="requiredSignatures">The number of required signatures (M). Must be at least 1 and at most N.</param>
    /// <param name="publicKeys">The public keys. Each must be 33 bytes (compressed) or 65 bytes (uncompressed). At most 20 keys.</param>
    /// <returns>The bare multisig script.</returns>
    /// <exception cref="ArgumentException">Thrown when parameters are invalid.</exception>
    public static Script MultiSig(int requiredSignatures, byte[][] publicKeys)
    {
        ArgumentNullException.ThrowIfNull(publicKeys);

        int n = publicKeys.Length;

        if (n == 0)
            throw new ArgumentException("At least one public key is required.", nameof(publicKeys));

        if (n > 20)
            throw new ArgumentException("Number of public keys must be at most 20 (Bitcoin consensus limit).", nameof(publicKeys));

        if (requiredSignatures < 1)
            throw new ArgumentException("Required signatures (M) must be at least 1.", nameof(requiredSignatures));

        if (requiredSignatures > n)
            throw new ArgumentException("Required signatures (M) must be at most the number of public keys (N).", nameof(requiredSignatures));

        for (int i = 0; i < publicKeys.Length; i++)
        {
            if (publicKeys[i].Length != 33 && publicKeys[i].Length != 65)
                throw new ArgumentException($"Public key at index {i} must be 33 bytes (compressed) or 65 bytes (uncompressed), got {publicKeys[i].Length} bytes.", nameof(publicKeys));
        }

        var builder = new ScriptBuilder();
        builder.PushNumber(requiredSignatures);

        for (int i = 0; i < publicKeys.Length; i++)
            builder.PushData(publicKeys[i]);

        builder.PushNumber(n);
        builder.Op(Opcode.OP_CHECKMULTISIG);

        return builder.Build();
    }

    /// <summary>
    /// Creates an M-of-N bare multisig output script.
    /// Convenience overload that accepts public keys as individual arguments.
    /// Pattern: OP_M &lt;pubkey1&gt; &lt;pubkey2&gt; ... &lt;pubkeyN&gt; OP_N OP_CHECKMULTISIG
    /// </summary>
    /// <param name="requiredSignatures">The number of required signatures (M). Must be at least 1 and at most N.</param>
    /// <param name="publicKeys">The public keys. Each must be 33 bytes (compressed) or 65 bytes (uncompressed). At most 20 keys.</param>
    /// <returns>The bare multisig script.</returns>
    /// <exception cref="ArgumentException">Thrown when parameters are invalid.</exception>
    public static Script MultiSig(int requiredSignatures, params ReadOnlyMemory<byte>[] publicKeys)
    {
        ArgumentNullException.ThrowIfNull(publicKeys);

        var arrays = new byte[publicKeys.Length][];
        for (int i = 0; i < publicKeys.Length; i++)
            arrays[i] = publicKeys[i].ToArray();

        return MultiSig(requiredSignatures, arrays);
    }

    /// <summary>
    /// Creates a P2SH output script wrapping an M-of-N multisig redeem script.
    /// Returns both the P2SH output script and the multisig redeem script.
    /// </summary>
    /// <param name="requiredSignatures">The number of required signatures (M). Must be at least 1 and at most N.</param>
    /// <param name="publicKeys">The public keys. Each must be 33 bytes (compressed) or 65 bytes (uncompressed). At most 20 keys.</param>
    /// <returns>A tuple containing the P2SH output script and the multisig redeem script.</returns>
    /// <exception cref="ArgumentException">Thrown when parameters are invalid.</exception>
    public static (Script OutputScript, Script RedeemScript) P2ShMultiSig(int requiredSignatures, params byte[][] publicKeys)
    {
        Script redeemScript = MultiSig(requiredSignatures, publicKeys);
        UInt160 scriptHash = BitcoinHash.Hash160(redeemScript.AsSpan());
        Script outputScript = P2Sh(scriptHash.AsSpan());
        return (outputScript, redeemScript);
    }

    // ── Internal helpers ────────────────────────────────────────────

    /// <summary>
    /// Pushes raw bytes with a direct length prefix, bypassing minimal encoding.
    /// Used by standard script factories where exact byte layout matters.
    /// </summary>
    private ScriptBuilder PushBytes(ReadOnlySpan<byte> data)
    {
        // Always use direct push (length byte + data), no minimal opcode substitution.
        _stream.WriteByte((byte)data.Length);
        _stream.Write(data);
        return this;
    }

    /// <summary>
    /// Encodes a long value as a Bitcoin script number (little-endian with sign bit).
    /// </summary>
    private static byte[] EncodeScriptNumber(long value)
    {
        if (value == 0)
            return Array.Empty<byte>();

        bool negative = value < 0;
        ulong absValue = negative ? (ulong)-value : (ulong)value;

        // Determine the number of bytes needed.
        var result = new List<byte>();
        while (absValue > 0)
        {
            result.Add((byte)(absValue & 0xff));
            absValue >>= 8;
        }

        // If the most significant byte has the high bit set, we need an extra byte for the sign.
        if ((result[^1] & 0x80) != 0)
        {
            result.Add(negative ? (byte)0x80 : (byte)0x00);
        }
        else if (negative)
        {
            result[^1] |= 0x80;
        }

        return result.ToArray();
    }
}
