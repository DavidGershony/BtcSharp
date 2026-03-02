namespace BtcSharp.Script;

/// <summary>
/// An immutable wrapper over a byte array representing a Bitcoin script.
/// </summary>
public sealed class Script : IEquatable<Script>
{
    /// <summary>An empty script (zero bytes).</summary>
    public static readonly Script Empty = new(ReadOnlySpan<byte>.Empty);

    private readonly byte[] _data;

    /// <summary>
    /// Creates a new <see cref="Script"/> from the given bytes. The data is copied.
    /// </summary>
    /// <param name="data">The raw script bytes.</param>
    public Script(ReadOnlySpan<byte> data)
    {
        _data = data.ToArray();
    }

    /// <summary>
    /// Gets the length of the script in bytes.
    /// </summary>
    public int Length => _data.Length;

    /// <summary>
    /// Returns a read-only span over the raw script bytes.
    /// </summary>
    /// <returns>A <see cref="ReadOnlySpan{T}"/> over the script bytes.</returns>
    public ReadOnlySpan<byte> AsSpan() => _data;

    /// <summary>
    /// Returns a copy of the raw script bytes as a new array.
    /// </summary>
    /// <returns>A new byte array containing the script bytes.</returns>
    public byte[] ToBytes() => (byte[])_data.Clone();

    // ── Standard script template detection ──────────────────────────

    /// <summary>
    /// Gets a value indicating whether this script is a Pay-to-Public-Key-Hash (P2PKH) script.
    /// Pattern: OP_DUP OP_HASH160 &lt;20 bytes&gt; OP_EQUALVERIFY OP_CHECKSIG
    /// </summary>
    public bool IsP2Pkh =>
        _data.Length == 25 &&
        _data[0] == (byte)Opcode.OP_DUP &&
        _data[1] == (byte)Opcode.OP_HASH160 &&
        _data[2] == 20 &&
        _data[23] == (byte)Opcode.OP_EQUALVERIFY &&
        _data[24] == (byte)Opcode.OP_CHECKSIG;

    /// <summary>
    /// Gets a value indicating whether this script is a Pay-to-Script-Hash (P2SH) script.
    /// Pattern: OP_HASH160 &lt;20 bytes&gt; OP_EQUAL
    /// </summary>
    public bool IsP2Sh =>
        _data.Length == 23 &&
        _data[0] == (byte)Opcode.OP_HASH160 &&
        _data[1] == 20 &&
        _data[22] == (byte)Opcode.OP_EQUAL;

    /// <summary>
    /// Gets a value indicating whether this script is a Pay-to-Witness-Public-Key-Hash (P2WPKH) script.
    /// Pattern: OP_0 &lt;20 bytes&gt;
    /// </summary>
    public bool IsP2Wpkh =>
        _data.Length == 22 &&
        _data[0] == (byte)Opcode.OP_0 &&
        _data[1] == 20;

    /// <summary>
    /// Gets a value indicating whether this script is a Pay-to-Witness-Script-Hash (P2WSH) script.
    /// Pattern: OP_0 &lt;32 bytes&gt;
    /// </summary>
    public bool IsP2Wsh =>
        _data.Length == 34 &&
        _data[0] == (byte)Opcode.OP_0 &&
        _data[1] == 32;

    /// <summary>
    /// Gets a value indicating whether this script is a Pay-to-Taproot (P2TR) script.
    /// Pattern: OP_1 &lt;32 bytes&gt;
    /// </summary>
    public bool IsP2Tr =>
        _data.Length == 34 &&
        _data[0] == (byte)Opcode.OP_1 &&
        _data[1] == 32;

    /// <summary>
    /// Gets a value indicating whether this script is an OP_RETURN (data carrier) script.
    /// Pattern: OP_RETURN followed by any data.
    /// </summary>
    public bool IsOpReturn =>
        _data.Length >= 1 &&
        _data[0] == (byte)Opcode.OP_RETURN;

    /// <summary>
    /// Gets a value indicating whether this script is a bare multisig script.
    /// Pattern: OP_M &lt;pubkey1&gt; ... &lt;pubkeyN&gt; OP_N OP_CHECKMULTISIG
    /// </summary>
    public bool IsMultiSig => TryGetMultiSigParameters(out _, out _, out _);

    /// <summary>
    /// Tries to extract multisig parameters from this script.
    /// Returns true if this is a valid multisig script, with M, N, and the public keys.
    /// </summary>
    /// <param name="m">When this method returns <c>true</c>, contains the number of required signatures.</param>
    /// <param name="n">When this method returns <c>true</c>, contains the total number of public keys.</param>
    /// <param name="publicKeys">When this method returns <c>true</c>, contains the extracted public keys.</param>
    /// <returns><c>true</c> if this is a valid multisig script; otherwise <c>false</c>.</returns>
    public bool TryGetMultiSigParameters(out int m, out int n, out byte[][] publicKeys)
    {
        m = 0;
        n = 0;
        publicKeys = Array.Empty<byte[]>();

        // Minimum script: OP_M <33-byte push> OP_N OP_CHECKMULTISIG = 1 + 34 + 1 + 1 = 37 bytes
        if (_data.Length < 37)
            return false;

        // Last byte must be OP_CHECKMULTISIG
        if (_data[^1] != (byte)Opcode.OP_CHECKMULTISIG)
            return false;

        // First byte must be OP_1 through OP_16 (M value)
        byte mByte = _data[0];
        if (mByte < (byte)Opcode.OP_1 || mByte > (byte)Opcode.OP_16)
            return false;
        int mValue = mByte - (byte)Opcode.OP_1 + 1;

        // Second-to-last byte (before OP_CHECKMULTISIG) must be OP_1 through OP_16 (N value)
        byte nByte = _data[^2];
        if (nByte < (byte)Opcode.OP_1 || nByte > (byte)Opcode.OP_16)
            return false;
        int nValue = nByte - (byte)Opcode.OP_1 + 1;

        // M must be <= N
        if (mValue > nValue)
            return false;

        // N must be <= 20
        if (nValue > 20)
            return false;

        // Parse exactly N pubkey pushes between M and N
        var keys = new byte[nValue][];
        int offset = 1; // skip M opcode
        int end = _data.Length - 2; // stop before N opcode and OP_CHECKMULTISIG

        for (int i = 0; i < nValue; i++)
        {
            if (offset >= end)
                return false;

            // Read the push length prefix (direct push: 1-75 bytes)
            int pushLen = _data[offset];
            if (pushLen != 33 && pushLen != 65)
                return false;

            offset++; // skip length byte

            if (offset + pushLen > end)
                return false;

            keys[i] = new byte[pushLen];
            Array.Copy(_data, offset, keys[i], 0, pushLen);
            offset += pushLen;
        }

        // After parsing all keys, we should be exactly at the N opcode position
        if (offset != end)
            return false;

        m = mValue;
        n = nValue;
        publicKeys = keys;
        return true;
    }

    /// <summary>
    /// Extracts the witness version from this script if it is a valid witness program.
    /// A witness program is: version_byte (OP_0 to OP_16) followed by a direct push of 2 to 40 bytes.
    /// </summary>
    /// <returns>The witness version (0-16), or -1 if this is not a valid witness program.</returns>
    public int GetWitnessVersion()
    {
        // Minimum: version_byte + length_byte + 2 data bytes = 4
        // Maximum: version_byte + length_byte + 40 data bytes = 42
        if (_data.Length < 4 || _data.Length > 42)
            return -1;

        byte versionByte = _data[0];
        int version;

        if (versionByte == (byte)Opcode.OP_0)
            version = 0;
        else if (versionByte >= (byte)Opcode.OP_1 && versionByte <= (byte)Opcode.OP_16)
            version = versionByte - (byte)Opcode.OP_1 + 1;
        else
            return -1;

        // Second byte is the direct push length (2..40).
        int programLen = _data[1];
        if (programLen < 2 || programLen > 40)
            return -1;

        // Total script length must be exactly version_byte + length_byte + program_bytes.
        if (_data.Length != 2 + programLen)
            return -1;

        return version;
    }

    // ── Parse / TryParse ────────────────────────────────────────────

    /// <summary>
    /// Parses a hexadecimal string into a <see cref="Script"/>.
    /// </summary>
    /// <param name="hex">A hex string representing the script bytes.</param>
    /// <returns>A new <see cref="Script"/> instance.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="hex"/> is <c>null</c>.</exception>
    /// <exception cref="FormatException">Thrown when <paramref name="hex"/> is not a valid hex string.</exception>
    public static Script Parse(string hex)
    {
        ArgumentNullException.ThrowIfNull(hex);

        if (!TryParse(hex, out var result))
            throw new FormatException("Invalid hex string for Script.");

        return result;
    }

    /// <summary>
    /// Tries to parse a hexadecimal string into a <see cref="Script"/>.
    /// </summary>
    /// <param name="hex">A hex string representing the script bytes, or <c>null</c>.</param>
    /// <param name="result">When this method returns <c>true</c>, contains the parsed <see cref="Script"/>.</param>
    /// <returns><c>true</c> if parsing succeeded; otherwise <c>false</c>.</returns>
    public static bool TryParse(string? hex, out Script? result)
    {
        result = null;
        if (hex is null)
            return false;

        var trimmed = hex.AsSpan().Trim();
        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            trimmed = trimmed.Slice(2);

        if (trimmed.Length % 2 != 0)
            return false;

        try
        {
            byte[] bytes = Convert.FromHexString(trimmed);
            result = new Script(bytes);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    // ── ToString ────────────────────────────────────────────────────

    /// <summary>
    /// Returns the script as a lowercase hexadecimal string.
    /// </summary>
    /// <returns>A lowercase hex string.</returns>
    public override string ToString() => Convert.ToHexStringLower(_data);

    // ── Equality ────────────────────────────────────────────────────

    /// <inheritdoc/>
    public bool Equals(Script? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return _data.AsSpan().SequenceEqual(other._data);
    }

    /// <inheritdoc/>
    public override bool Equals(object? obj) => Equals(obj as Script);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        foreach (byte b in _data)
            hash.Add(b);
        return hash.ToHashCode();
    }

    /// <summary>Determines whether two <see cref="Script"/> instances are equal.</summary>
    public static bool operator ==(Script? left, Script? right)
    {
        if (left is null) return right is null;
        return left.Equals(right);
    }

    /// <summary>Determines whether two <see cref="Script"/> instances are not equal.</summary>
    public static bool operator !=(Script? left, Script? right) => !(left == right);
}
