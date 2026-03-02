// Copyright (c) BtcSharp contributors
// Ported from libsecp256k1 (MIT/Apache-2.0) via NBitcoin.Secp256k1

using System;

namespace BtcSharp.Secp256k1.Signature;

/// <summary>
/// An ECDSA signature consisting of (r, s) scalar values modulo the secp256k1 group order.
/// </summary>
/// <remarks>
/// <para>
/// An ECDSA signature proves knowledge of a private key corresponding to a public key,
/// for a given message hash. The r component is derived from the x-coordinate of the
/// ephemeral public key R = k*G, and the s component encodes the relationship between
/// the message, private key, and nonce.
/// </para>
/// <para>
/// Both r and s must be in the range [1, N-1] where N is the secp256k1 group order.
/// </para>
/// </remarks>
public readonly struct EcdsaSignature : IEquatable<EcdsaSignature>
{
    /// <summary>The r component of the signature, derived from the ephemeral key.</summary>
    public Scalar R { get; }

    /// <summary>The s component of the signature, encoding the signing equation.</summary>
    public Scalar S { get; }

    /// <summary>
    /// Constructs an ECDSA signature from r and s scalar values.
    /// </summary>
    /// <param name="r">The r component. Must be non-zero and less than the group order.</param>
    /// <param name="s">The s component. Must be non-zero and less than the group order.</param>
    public EcdsaSignature(in Scalar r, in Scalar s)
    {
        R = r;
        S = s;
    }

    /// <summary>
    /// Parse a DER-encoded ECDSA signature.
    /// </summary>
    /// <remarks>
    /// <para>
    /// DER format: 0x30 [total-length] 0x02 [r-length] [r-bytes] 0x02 [s-length] [s-bytes]
    /// </para>
    /// <para>
    /// The r and s values are encoded as big-endian signed integers. A leading 0x00 byte
    /// is present when the most significant bit of the value is set (to indicate a positive number).
    /// </para>
    /// <para>
    /// This parser follows the same lax DER parsing rules as libsecp256k1, which is more
    /// permissive than strict DER to maintain consensus compatibility with Bitcoin.
    /// </para>
    /// </remarks>
    /// <param name="der">The DER-encoded signature bytes.</param>
    /// <param name="signature">On success, receives the parsed signature.</param>
    /// <returns>True if the signature was successfully parsed; false otherwise.</returns>
    public static bool TryParse(ReadOnlySpan<byte> der, out EcdsaSignature signature)
    {
        signature = default;

        // Minimum DER signature: 30 06 02 01 rr 02 01 ss = 8 bytes
        if (der.Length < 8 || der[0] != 0x30)
            return false;

        int totalLen = der[1];

        // totalLen must cover at least the two integer tag/length pairs
        if (totalLen < 4)
            return false;

        // The total length field can be less than der.Length (trailing bytes are ignored
        // per lax DER parsing), but must not exceed the available data.
        if (totalLen + 2 > der.Length)
            return false;

        int pos = 2;
        int endPos = 2 + totalLen;

        // Parse r integer
        if (!TryParseDerInteger(der, ref pos, endPos, out var rBytes))
            return false;

        // Parse s integer
        if (!TryParseDerInteger(der, ref pos, endPos, out var sBytes))
            return false;

        // Convert r and s byte spans to Scalars
        if (!TryBytesToScalar(rBytes, out var r) || !TryBytesToScalar(sBytes, out var s))
            return false;

        // r and s must both be non-zero
        if (r.IsZero || s.IsZero)
            return false;

        signature = new EcdsaSignature(r, s);
        return true;
    }

    /// <summary>
    /// Parse a DER integer element (tag 0x02, length, value) from the given buffer.
    /// </summary>
    /// <param name="buffer">The full DER buffer.</param>
    /// <param name="pos">Current position; advanced past the integer on success.</param>
    /// <param name="endPos">The boundary position (end of the SEQUENCE content).</param>
    /// <param name="value">On success, the integer value bytes (stripped of any leading sign byte).</param>
    /// <returns>True if an integer was successfully parsed.</returns>
    private static bool TryParseDerInteger(
        ReadOnlySpan<byte> buffer,
        ref int pos,
        int endPos,
        out ReadOnlySpan<byte> value)
    {
        value = default;

        // Must have at least tag + length
        if (pos + 2 > endPos)
            return false;

        // Tag must be INTEGER (0x02)
        if (buffer[pos] != 0x02)
            return false;
        pos++;

        int len = buffer[pos];
        pos++;

        // Length must be at least 1 and not exceed remaining content
        if (len == 0 || pos + len > endPos)
            return false;

        // The integer value must not have unnecessary leading zeros per DER,
        // except a single 0x00 before a byte with the high bit set.
        // However, we use lax parsing: we skip any number of leading zero bytes,
        // as long as the result fits in 32 bytes.

        var raw = buffer.Slice(pos, len);
        pos += len;

        // Check for negative numbers (high bit set on first byte with no leading zero).
        // ECDSA r and s are always positive, so reject negative encodings.
        if ((raw[0] & 0x80) != 0)
            return false;

        // Strip all leading zero bytes
        int start = 0;
        while (start < raw.Length - 1 && raw[start] == 0)
            start++;

        value = raw.Slice(start);
        return true;
    }

    /// <summary>
    /// Converts a trimmed big-endian byte span (1 to 32 bytes) to a Scalar.
    /// </summary>
    /// <param name="bytes">The trimmed big-endian integer bytes (no leading zeros except possibly one byte).</param>
    /// <param name="scalar">On success, the resulting scalar value.</param>
    /// <returns>True if the conversion succeeded (value fits in 32 bytes and does not overflow N).</returns>
    private static bool TryBytesToScalar(ReadOnlySpan<byte> bytes, out Scalar scalar)
    {
        scalar = default;

        if (bytes.Length > 32)
            return false;

        // Right-align into a 32-byte buffer
        Span<byte> buf = stackalloc byte[32];
        buf.Clear();
        bytes.CopyTo(buf.Slice(32 - bytes.Length));

        scalar = Scalar.Create(buf, out int overflow);

        // If the value overflowed N, that means r or s >= N, which is invalid
        if (overflow != 0)
            return false;

        return true;
    }

    /// <summary>
    /// Parse a compact 64-byte signature consisting of 32 bytes of r followed by 32 bytes of s,
    /// both in big-endian byte order.
    /// </summary>
    /// <param name="compact64">Exactly 64 bytes: r (32 bytes) || s (32 bytes).</param>
    /// <param name="signature">On success, receives the parsed signature.</param>
    /// <returns>True if the signature was successfully parsed; false otherwise.</returns>
    public static bool TryParseCompact(ReadOnlySpan<byte> compact64, out EcdsaSignature signature)
    {
        signature = default;

        if (compact64.Length != 64)
            return false;

        var r = Scalar.Create(compact64.Slice(0, 32), out int rOverflow);
        var s = Scalar.Create(compact64.Slice(32, 32), out int sOverflow);

        if (rOverflow != 0 || sOverflow != 0)
            return false;

        if (r.IsZero || s.IsZero)
            return false;

        signature = new EcdsaSignature(r, s);
        return true;
    }

    /// <summary>
    /// Normalize this signature to low-S form per BIP 62.
    /// If s &gt; N/2, replace s with N - s. The resulting signature is semantically
    /// equivalent but ensures a canonical form that prevents malleability.
    /// </summary>
    /// <param name="wasAlreadyLow">
    /// Set to true if the original s value was already in low-S form;
    /// false if it was negated.
    /// </param>
    /// <returns>A new signature with s in the range [1, N/2].</returns>
    public EcdsaSignature NormalizeLowS(out bool wasAlreadyLow)
    {
        wasAlreadyLow = !S.IsHigh;
        if (wasAlreadyLow)
            return this;
        return new EcdsaSignature(R, S.Negate());
    }

    /// <summary>
    /// Returns whether this signature's s value is in low-S form (s &lt;= N/2).
    /// </summary>
    /// <returns>True if s is not high; false otherwise.</returns>
    public bool IsLowS => !S.IsHigh;

    /// <summary>
    /// Write this signature as a compact 64-byte encoding: r (32 bytes) || s (32 bytes),
    /// both in big-endian byte order.
    /// </summary>
    /// <param name="output">A span of at least 64 bytes to receive the compact encoding.</param>
    public void WriteCompact(Span<byte> output)
    {
        if (output.Length < 64)
            throw new ArgumentException("Output span must be at least 64 bytes.", nameof(output));

        R.WriteTo(output.Slice(0, 32));
        S.WriteTo(output.Slice(32, 32));
    }

    /// <summary>
    /// Write this signature in DER encoding.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The DER encoding format is:
    /// 0x30 [total-length] 0x02 [r-length] [r-bytes] 0x02 [s-length] [s-bytes]
    /// </para>
    /// <para>
    /// The maximum output length is 72 bytes (for r and s that each require 33 bytes
    /// including a leading sign byte). The minimum is 8 bytes.
    /// </para>
    /// </remarks>
    /// <param name="output">A span of at least 72 bytes to receive the DER encoding.</param>
    /// <returns>The number of bytes actually written.</returns>
    public int WriteDer(Span<byte> output)
    {
        if (output.Length < 72)
            throw new ArgumentException("Output span must be at least 72 bytes.", nameof(output));

        // Serialize r and s to big-endian 32-byte buffers
        Span<byte> rBuf = stackalloc byte[32];
        Span<byte> sBuf = stackalloc byte[32];
        R.WriteTo(rBuf);
        S.WriteTo(sBuf);

        // Encode each as a DER integer into a temporary buffer
        // A DER integer for a 32-byte value needs at most 33 bytes (with sign byte)
        Span<byte> rDer = stackalloc byte[33];
        int rLen = EncodeDerInteger(rBuf, rDer);

        Span<byte> sDer = stackalloc byte[33];
        int sLen = EncodeDerInteger(sBuf, sDer);

        // Build the SEQUENCE
        int innerLen = 2 + rLen + 2 + sLen; // tag + length + value for each integer
        int pos = 0;

        output[pos++] = 0x30; // SEQUENCE tag
        output[pos++] = (byte)innerLen;

        output[pos++] = 0x02; // INTEGER tag for r
        output[pos++] = (byte)rLen;
        rDer.Slice(0, rLen).CopyTo(output.Slice(pos));
        pos += rLen;

        output[pos++] = 0x02; // INTEGER tag for s
        output[pos++] = (byte)sLen;
        sDer.Slice(0, sLen).CopyTo(output.Slice(pos));
        pos += sLen;

        return pos;
    }

    /// <summary>
    /// Encodes a 32-byte big-endian unsigned value as a DER integer (the value portion only,
    /// without the 0x02 tag and length). Leading zeros are stripped and a leading 0x00 sign
    /// byte is prepended when necessary to keep the value positive.
    /// </summary>
    /// <param name="value">A 32-byte big-endian unsigned integer.</param>
    /// <param name="output">A span of at least 33 bytes to receive the encoded value.</param>
    /// <returns>The number of bytes written.</returns>
    private static int EncodeDerInteger(ReadOnlySpan<byte> value, Span<byte> output)
    {
        // Find the first non-zero byte (skip leading zeros)
        int start = 0;
        while (start < value.Length - 1 && value[start] == 0)
            start++;

        ReadOnlySpan<byte> trimmed = value.Slice(start);

        // If the high bit is set, we must prepend a 0x00 sign byte
        // to ensure the integer is interpreted as positive in DER.
        bool needSignByte = (trimmed[0] & 0x80) != 0;

        int pos = 0;
        if (needSignByte)
        {
            output[pos++] = 0x00;
        }

        trimmed.CopyTo(output.Slice(pos));
        pos += trimmed.Length;

        return pos;
    }

    /// <summary>
    /// Returns the maximum possible DER-encoded length for this signature (72 bytes).
    /// The actual length may be smaller. Use <see cref="WriteDer"/> to get the exact length.
    /// </summary>
    public static int MaxDerLength => 72;

    /// <summary>
    /// Determines whether this signature is equal to another signature.
    /// Two signatures are equal if both their r and s components are identical.
    /// </summary>
    /// <param name="other">The signature to compare with.</param>
    /// <returns>True if the signatures are equal; false otherwise.</returns>
    public bool Equals(EcdsaSignature other) => R.Equals(other.R) && S.Equals(other.S);

    /// <inheritdoc />
    public override bool Equals(object? obj) => obj is EcdsaSignature other && Equals(other);

    /// <inheritdoc />
    public override int GetHashCode() => HashCode.Combine(R.GetHashCode(), S.GetHashCode());

    /// <summary>
    /// Determines whether two ECDSA signatures are equal.
    /// </summary>
    /// <param name="left">The first signature.</param>
    /// <param name="right">The second signature.</param>
    /// <returns>True if the signatures are equal; false otherwise.</returns>
    public static bool operator ==(EcdsaSignature left, EcdsaSignature right) => left.Equals(right);

    /// <summary>
    /// Determines whether two ECDSA signatures are not equal.
    /// </summary>
    /// <param name="left">The first signature.</param>
    /// <param name="right">The second signature.</param>
    /// <returns>True if the signatures are not equal; false otherwise.</returns>
    public static bool operator !=(EcdsaSignature left, EcdsaSignature right) => !left.Equals(right);

    /// <inheritdoc />
    public override string ToString()
    {
        Span<byte> compact = stackalloc byte[64];
        WriteCompact(compact);
        return $"EcdsaSignature(r={Convert.ToHexString(compact.Slice(0, 32))}, s={Convert.ToHexString(compact.Slice(32, 32))})";
    }
}
