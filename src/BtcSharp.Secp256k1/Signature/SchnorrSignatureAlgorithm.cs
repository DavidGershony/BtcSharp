using System.Text;

namespace BtcSharp.Secp256k1.Signature;

/// <summary>
/// BIP-340 Schnorr signature creation and verification using secp256k1.
/// </summary>
/// <remarks>
/// <para>
/// Implements the BIP-340 specification for 64-byte Schnorr signatures over the secp256k1 curve.
/// These signatures are used in Bitcoin's Taproot (BIP-341) and related protocols.
/// </para>
/// <para>
/// Key properties of BIP-340 Schnorr signatures:
/// <list type="bullet">
///   <item>Signatures are 64 bytes (32-byte R.x + 32-byte s), with no recovery flag.</item>
///   <item>Public keys are 32-byte x-only keys (even y-coordinate is implicit).</item>
///   <item>Uses tagged hashes (SHA256 with domain-separated prefixes) for challenge and nonce derivation.</item>
///   <item>The nonce is derived deterministically from the private key, message, and optional auxiliary randomness.</item>
/// </list>
/// </para>
/// </remarks>
public static class SchnorrSignatureAlgorithm
{
    // BIP-340 tagged hashes use specific tags
    private static readonly byte[] ChallengeTag = Encoding.UTF8.GetBytes("BIP0340/challenge");
    private static readonly byte[] AuxTag = Encoding.UTF8.GetBytes("BIP0340/aux");
    private static readonly byte[] NonceTag = Encoding.UTF8.GetBytes("BIP0340/nonce");

    /// <summary>
    /// Create a BIP-340 Schnorr signature.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This method follows the BIP-340 signing algorithm:
    /// </para>
    /// <list type="number">
    ///   <item>The private key is negated if the corresponding public key has an odd y-coordinate.</item>
    ///   <item>Auxiliary randomness is mixed with the private key via a tagged hash to produce <c>t</c>.</item>
    ///   <item>A deterministic nonce <c>k</c> is derived using <c>TaggedHash("BIP0340/nonce", t || P.x || msg)</c>.</item>
    ///   <item>The nonce point <c>R = k*G</c> is computed; <c>k</c> is negated if <c>R.y</c> is odd.</item>
    ///   <item>The challenge <c>e = TaggedHash("BIP0340/challenge", R.x || P.x || msg) mod n</c> is computed.</item>
    ///   <item>The signature is <c>(R.x, (k + e * d) mod n)</c> where <c>d</c> is the (possibly negated) private key.</item>
    /// </list>
    /// </remarks>
    /// <param name="message">The message to sign (any length).</param>
    /// <param name="privateKey">The EC private key. The key will be negated internally if the public key y-coordinate is odd.</param>
    /// <param name="auxiliaryRand32">Optional 32-byte auxiliary randomness for nonce derivation.
    /// If provided, it is mixed into the nonce generation to provide protection against certain side-channel attacks.
    /// Pass an empty span to use deterministic-only nonce generation.</param>
    /// <param name="signature">When this method returns true, contains the resulting 64-byte Schnorr signature.</param>
    /// <returns>True if the signature was successfully created; false if the derived nonce is zero (astronomically unlikely).</returns>
    public static bool TrySign(ReadOnlySpan<byte> message, ECPrivateKey privateKey, ReadOnlySpan<byte> auxiliaryRand32, out SchnorrSignature signature)
    {
        signature = default;

        // Get the private key scalar and public key point
        Span<byte> secBytes = stackalloc byte[32];
        privateKey.WriteToSpan(secBytes);
        var sec = Scalar.Create(secBytes, out _);

        // Compute P = sec * G
        var pubPoint = Secp256k1Context.Instance.GeneratorMultiply(in sec);

        // If P.y is odd, negate the secret key (BIP-340 requires even y)
        Span<byte> pubXBytes = stackalloc byte[32];
        pubPoint.X.WriteTo(pubXBytes);

        if (pubPoint.Y.IsOdd)
        {
            sec = sec.Negate();
        }

        // Step 1: t = seckey XOR TaggedHash("BIP0340/aux", aux_rand)
        Span<byte> t = stackalloc byte[32];
        if (auxiliaryRand32.Length == 32)
        {
            Span<byte> auxHash = stackalloc byte[32];
            TaggedHash(AuxTag, auxiliaryRand32, auxHash);
            sec.WriteTo(t);
            for (int i = 0; i < 32; i++) t[i] ^= auxHash[i];
        }
        else
        {
            sec.WriteTo(t);
        }

        // Step 2: rand = TaggedHash("BIP0340/nonce", t || P.x || msg)
        Span<byte> rand = stackalloc byte[32];
        {
            var sha = Internal.Sha256.CreateTagged(NonceTag);
            sha.Write(t);
            sha.Write(pubXBytes);
            sha.Write(message);
            sha.Finalize(rand);
        }

        // Step 3: k' = int(rand) mod n, fail if k' = 0
        var kPrime = Scalar.Create(rand, out _);
        if (kPrime.IsZero)
        {
            secBytes.Clear();
            t.Clear();
            return false;
        }

        // Step 4: R = k' * G
        var rPoint = Secp256k1Context.Instance.GeneratorMultiply(in kPrime);

        // Step 5: If R.y is odd, negate k (BIP-340 requires R to have even y)
        var k = kPrime;
        if (rPoint.Y.IsOdd)
        {
            k = k.Negate();
        }

        // Step 6: e = TaggedHash("BIP0340/challenge", R.x || P.x || msg) mod n
        Span<byte> rxBytes = stackalloc byte[32];
        rPoint.X.WriteTo(rxBytes);

        Span<byte> eBytes = stackalloc byte[32];
        {
            var sha = Internal.Sha256.CreateTagged(ChallengeTag);
            sha.Write(rxBytes);
            sha.Write(pubXBytes);
            sha.Write(message);
            sha.Finalize(eBytes);
        }
        var e = Scalar.Create(eBytes, out _);

        // Step 7: sig = R.x || bytes((k + e * sec) mod n)
        var s = e.Multiply(in sec);
        s = k.Add(in s, out _);

        Span<byte> sBytes = stackalloc byte[32];
        s.WriteTo(sBytes);

        signature = SchnorrSignature.Create(rxBytes, sBytes);

        // Clear sensitive data from the stack
        secBytes.Clear();
        t.Clear();
        rand.Clear();

        return true;
    }

    /// <summary>
    /// Verify a BIP-340 Schnorr signature against an x-only public key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This method follows the BIP-340 verification algorithm:
    /// </para>
    /// <list type="number">
    ///   <item>Parse R.x from the first 32 bytes as a field element and s from the last 32 bytes as a scalar.</item>
    ///   <item>Compute the challenge: <c>e = TaggedHash("BIP0340/challenge", R.x || P.x || msg) mod n</c>.</item>
    ///   <item>Compute <c>R' = s*G - e*P</c> using multi-scalar multiplication.</item>
    ///   <item>Verify that <c>R'</c> is not the point at infinity, that <c>R'.y</c> is even,
    ///         and that <c>R'.x == R.x</c>.</item>
    /// </list>
    /// </remarks>
    /// <param name="signature">The 64-byte Schnorr signature to verify.</param>
    /// <param name="message">The message that was signed (any length).</param>
    /// <param name="publicKey">The x-only public key of the signer.</param>
    /// <returns>True if the signature is valid; false otherwise.</returns>
    public static bool Verify(in SchnorrSignature signature, ReadOnlySpan<byte> message, in ECXOnlyPublicKey publicKey)
    {
        Span<byte> pubXBytes = stackalloc byte[32];
        publicKey.WriteToSpan(pubXBytes);

        // Parse R.x as field element
        var rx = FieldElement.Create(signature.RBytes, out bool rxOverflow);
        if (rxOverflow) return false;

        // Parse s as scalar
        var s = Scalar.Create(signature.SBytes, out int sOverflow);
        if (sOverflow != 0) return false;

        // e = TaggedHash("BIP0340/challenge", R.x || P.x || msg) mod n
        Span<byte> eBytes = stackalloc byte[32];
        {
            var sha = Internal.Sha256.CreateTagged(ChallengeTag);
            sha.Write(signature.RBytes);
            sha.Write(pubXBytes);
            sha.Write(message);
            sha.Finalize(eBytes);
        }
        var e = Scalar.Create(eBytes, out _);

        // R' = s*G - e*P
        // We compute this as s*G + (-e)*P
        var eNeg = e.Negate();
        var pubPoint = publicKey.ToGroupElement();
        var rPrime = Secp256k1Context.Instance.MultiplySumGeneratorAndPoint(in s, in pubPoint, in eNeg);

        // Fail if R' is the point at infinity
        if (rPrime.IsInfinity) return false;

        // Fail if R'.y is odd (BIP-340 requires even y for R)
        if (rPrime.Y.IsOdd) return false;

        // Fail if R'.x != r (the x-coordinate from the signature)
        Span<byte> rpxBytes = stackalloc byte[32];
        rPrime.X.WriteTo(rpxBytes);

        return rpxBytes.SequenceEqual(signature.RBytes);
    }

    /// <summary>
    /// Computes a BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || message).
    /// </summary>
    /// <param name="tag">The tag bytes (e.g., UTF-8 encoding of "BIP0340/challenge").</param>
    /// <param name="message">The message data to hash.</param>
    /// <param name="output">A span of at least 32 bytes to receive the hash output.</param>
    private static void TaggedHash(ReadOnlySpan<byte> tag, ReadOnlySpan<byte> message, Span<byte> output)
    {
        var sha = Internal.Sha256.CreateTagged(tag);
        sha.Write(message);
        sha.Finalize(output);
    }
}
