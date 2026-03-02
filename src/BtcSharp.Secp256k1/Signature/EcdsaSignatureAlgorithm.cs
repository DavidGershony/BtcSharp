// Copyright (c) BtcSharp contributors
// Ported from libsecp256k1 (MIT/Apache-2.0) via NBitcoin.Secp256k1

using System;

namespace BtcSharp.Secp256k1.Signature;

/// <summary>
/// ECDSA signature creation and verification using the secp256k1 elliptic curve.
/// </summary>
/// <remarks>
/// <para>
/// This class provides the core ECDSA operations:
/// </para>
/// <list type="bullet">
///   <item><description><see cref="TrySign"/> creates a deterministic ECDSA signature using
///   RFC 6979 nonce generation.</description></item>
///   <item><description><see cref="Verify"/> verifies an ECDSA signature against a message hash
///   and public key.</description></item>
/// </list>
/// <para>
/// All signatures produced by <see cref="TrySign"/> are automatically normalized to low-S form
/// per BIP 62, which prevents third-party malleability.
/// </para>
/// </remarks>
public static class EcdsaSignatureAlgorithm
{
    /// <summary>
    /// The maximum number of RFC 6979 nonce retry attempts before giving up.
    /// Under normal operation, the first nonce is almost always valid.
    /// </summary>
    private const int MaxNonceRetries = 100;

    /// <summary>
    /// Create an ECDSA signature for a 32-byte message hash using a 32-byte private key.
    /// Uses RFC 6979 deterministic nonce generation.
    /// The signature is automatically normalized to low-S form (BIP 62).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The signing algorithm:
    /// </para>
    /// <list type="number">
    ///   <item>Generate a deterministic nonce k using RFC 6979.</item>
    ///   <item>Compute the ephemeral point R = k * G.</item>
    ///   <item>Set r = R.x mod N (the x-coordinate of R reduced modulo the group order).</item>
    ///   <item>Compute s = k^(-1) * (message + r * privateKey) mod N.</item>
    ///   <item>Normalize s to low-S form if s &gt; N/2.</item>
    /// </list>
    /// <para>
    /// If any step produces an invalid intermediate value (zero r, zero s, or a point at infinity),
    /// the nonce counter is incremented and a new nonce is tried. This is exceedingly rare in practice.
    /// </para>
    /// </remarks>
    /// <param name="messageHash32">The 32-byte hash of the message to sign.</param>
    /// <param name="privateKey32">The 32-byte private key (must be in range [1, N-1]).</param>
    /// <param name="signature">On success, receives the produced ECDSA signature.</param>
    /// <returns>True if a valid signature was produced; false if inputs are invalid.</returns>
    public static bool TrySign(
        ReadOnlySpan<byte> messageHash32,
        ReadOnlySpan<byte> privateKey32,
        out EcdsaSignature signature)
    {
        signature = default;

        if (messageHash32.Length != 32 || privateKey32.Length != 32)
            return false;

        // Parse the private key as a scalar; must be in range [1, N-1]
        var seckey = Scalar.Create(privateKey32, out int overflow);
        if (overflow != 0 || seckey.IsZero)
            return false;

        // Parse the message hash as a scalar. The message hash is allowed to
        // overflow (be >= N); it is simply reduced mod N. This matches the
        // behavior of libsecp256k1 and is correct for ECDSA.
        var msg = Scalar.Create(messageHash32, out _);

        Span<byte> nonce32 = stackalloc byte[32];

        try
        {
            for (int counter = 0; counter < MaxNonceRetries; counter++)
            {
                // Generate the deterministic nonce k per RFC 6979
                if (!Rfc6979NonceFunction.TryGenerateNonce(
                        messageHash32, privateKey32, default, default, counter, nonce32))
                    continue;

                // Parse k as a scalar; must be in range [1, N-1]
                var k = Scalar.Create(nonce32, out int kOverflow);
                if (kOverflow != 0 || k.IsZero)
                    continue;

                // R = k * G (the ephemeral public key)
                var rPointJac = Secp256k1Context.Instance.GeneratorMultiplyJacobian(in k);
                if (rPointJac.IsInfinity)
                    continue;

                // r = R.x mod N
                // Convert the x-coordinate (a field element) to bytes, then to a scalar
                var rPointAffine = rPointJac.ToAffine();
                var rX = rPointAffine.X.Normalize();
                Span<byte> rxBytes = stackalloc byte[32];
                rX.WriteTo(rxBytes);
                var r = Scalar.Create(rxBytes, out _);

                if (r.IsZero)
                    continue;

                // s = k^(-1) * (msg + r * seckey) mod N
                var kInv = k.Inverse();
                var rTimesKey = r.Multiply(in seckey);
                var inner = rTimesKey.Add(in msg, out _);
                var s = kInv.Multiply(in inner);

                if (s.IsZero)
                    continue;

                // Normalize to low-S form per BIP 62
                signature = new EcdsaSignature(r, s).NormalizeLowS(out _);

                return true;
            }
        }
        finally
        {
            // Clear sensitive nonce data from the stack
            nonce32.Clear();
        }

        return false;
    }

    /// <summary>
    /// Create an ECDSA signature with optional additional entropy data mixed into the
    /// RFC 6979 nonce generation. This can provide additional protection against
    /// fault attacks on the signing process.
    /// </summary>
    /// <param name="messageHash32">The 32-byte hash of the message to sign.</param>
    /// <param name="privateKey32">The 32-byte private key (must be in range [1, N-1]).</param>
    /// <param name="extraEntropy">Additional entropy data to mix into nonce generation.</param>
    /// <param name="signature">On success, receives the produced ECDSA signature.</param>
    /// <returns>True if a valid signature was produced; false if inputs are invalid.</returns>
    public static bool TrySign(
        ReadOnlySpan<byte> messageHash32,
        ReadOnlySpan<byte> privateKey32,
        ReadOnlySpan<byte> extraEntropy,
        out EcdsaSignature signature)
    {
        signature = default;

        if (messageHash32.Length != 32 || privateKey32.Length != 32)
            return false;

        var seckey = Scalar.Create(privateKey32, out int overflow);
        if (overflow != 0 || seckey.IsZero)
            return false;

        var msg = Scalar.Create(messageHash32, out _);

        Span<byte> nonce32 = stackalloc byte[32];

        try
        {
            for (int counter = 0; counter < MaxNonceRetries; counter++)
            {
                if (!Rfc6979NonceFunction.TryGenerateNonce(
                        messageHash32, privateKey32, default, extraEntropy, counter, nonce32))
                    continue;

                var k = Scalar.Create(nonce32, out int kOverflow);
                if (kOverflow != 0 || k.IsZero)
                    continue;

                var rPointJac = Secp256k1Context.Instance.GeneratorMultiplyJacobian(in k);
                if (rPointJac.IsInfinity)
                    continue;

                var rPointAffine = rPointJac.ToAffine();
                var rX = rPointAffine.X.Normalize();
                Span<byte> rxBytes = stackalloc byte[32];
                rX.WriteTo(rxBytes);
                var r = Scalar.Create(rxBytes, out _);

                if (r.IsZero)
                    continue;

                var kInv = k.Inverse();
                var rTimesKey = r.Multiply(in seckey);
                var inner = rTimesKey.Add(in msg, out _);
                var s = kInv.Multiply(in inner);

                if (s.IsZero)
                    continue;

                signature = new EcdsaSignature(r, s).NormalizeLowS(out _);
                return true;
            }
        }
        finally
        {
            nonce32.Clear();
        }

        return false;
    }

    /// <summary>
    /// Verify an ECDSA signature against a message hash and public key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The verification algorithm:
    /// </para>
    /// <list type="number">
    ///   <item>Compute s_inv = s^(-1) mod N.</item>
    ///   <item>Compute u1 = message * s_inv mod N.</item>
    ///   <item>Compute u2 = r * s_inv mod N.</item>
    ///   <item>Compute the point R' = u1 * G + u2 * publicKey.</item>
    ///   <item>Verify that R'.x mod N equals r.</item>
    /// </list>
    /// <para>
    /// This method does not require the signature to be in low-S form. Both high-S and
    /// low-S signatures are accepted. If you need to enforce low-S (BIP 62), check
    /// <see cref="EcdsaSignature.IsLowS"/> before calling this method.
    /// </para>
    /// </remarks>
    /// <param name="signature">The ECDSA signature to verify.</param>
    /// <param name="messageHash32">The 32-byte hash of the signed message.</param>
    /// <param name="publicKey">The public key corresponding to the private key that created the signature.</param>
    /// <returns>True if the signature is valid for the given message and public key; false otherwise.</returns>
    public static bool Verify(
        in EcdsaSignature signature,
        ReadOnlySpan<byte> messageHash32,
        in GroupElement publicKey)
    {
        if (messageHash32.Length != 32)
            return false;

        // The public key must not be the point at infinity
        if (publicKey.IsInfinity)
            return false;

        // r and s must both be non-zero (a valid EcdsaSignature should always satisfy this,
        // but we check defensively)
        if (signature.R.IsZero || signature.S.IsZero)
            return false;

        // Parse the message hash as a scalar (may overflow, which is fine)
        var msg = Scalar.Create(messageHash32, out _);

        // s_inv = s^(-1) mod N
        var sInv = signature.S.Inverse();

        // u1 = msg * s^(-1) mod N
        var u1 = msg.Multiply(in sInv);

        // u2 = r * s^(-1) mod N
        var u2 = signature.R.Multiply(in sInv);

        // R' = u1 * G + u2 * publicKey
        var rPrimeJac = Secp256k1Context.Instance.MultiplySumGeneratorAndPointJacobian(in u1, in publicKey, in u2);

        if (rPrimeJac.IsInfinity)
            return false;

        // Convert to affine to extract the x-coordinate
        var rPrime = rPrimeJac.ToAffine();

        // Check: R'.x mod N == r
        var rPrimeX = rPrime.X.Normalize();
        Span<byte> rxBytes = stackalloc byte[32];
        rPrimeX.WriteTo(rxBytes);
        var rx = Scalar.Create(rxBytes, out _);

        return rx.Equals(signature.R);
    }
}
