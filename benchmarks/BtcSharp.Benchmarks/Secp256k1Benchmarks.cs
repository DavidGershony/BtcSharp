using BenchmarkDotNet.Attributes;
using BtcSharp.Secp256k1;
using BtcSharp.Secp256k1.Signature;

namespace BtcSharp.Benchmarks;

[MemoryDiagnoser]
public class Secp256k1Benchmarks
{
    private Scalar _scalar42;
    private Scalar _scalar137;
    private FieldElement _fe42;
    private FieldElement _fe137;
    private byte[] _privateKey = null!;
    private byte[] _messageHash = null!;
    private ECPrivateKey _ecPrivateKey = null!;
    private GroupElement _publicKey;
    private ECXOnlyPublicKey _xOnlyPublicKey = null!;
    private EcdsaSignature _ecdsaSig;
    private SchnorrSignature _schnorrSig;
    private byte[] _auxRand = null!;

    [GlobalSetup]
    public void Setup()
    {
        var bytes42 = new byte[32]; bytes42[31] = 42;
        var bytes137 = new byte[32]; bytes137[31] = 137;

        _scalar42 = Scalar.Create(bytes42, out _);
        _scalar137 = Scalar.Create(bytes137, out _);
        _fe42 = FieldElement.Create(bytes42, out _);
        _fe137 = FieldElement.Create(bytes137, out _);

        _privateKey = new byte[32]; _privateKey[31] = 1;
        _messageHash = System.Security.Cryptography.SHA256.HashData("benchmark"u8);
        ECPrivateKey.TryCreate(_privateKey, out _ecPrivateKey!);

        var keyScalar = Scalar.Create(_privateKey, out _);
        _publicKey = Secp256k1Context.Instance.GeneratorMultiply(in keyScalar);
        _xOnlyPublicKey = _ecPrivateKey.CreateXOnlyPublicKey();

        _auxRand = new byte[32];

        EcdsaSignatureAlgorithm.TrySign(_messageHash, _privateKey, out _ecdsaSig);
        SchnorrSignatureAlgorithm.TrySign(_messageHash, _ecPrivateKey, _auxRand, out _schnorrSig);
    }

    [Benchmark]
    public Scalar ScalarMultiply() => _scalar42.Multiply(in _scalar137);

    [Benchmark]
    public Scalar ScalarInverse() => _scalar42.Inverse();

    [Benchmark]
    public FieldElement FieldElementMultiply() => _fe42.Mul(in _fe137);

    [Benchmark]
    public FieldElement FieldElementInverse() => _fe42.Inverse();

    [Benchmark]
    public GroupElement GeneratorMultiply() => Secp256k1Context.Instance.GeneratorMultiply(in _scalar42);

    [Benchmark]
    public bool EcdsaSign()
    {
        EcdsaSignatureAlgorithm.TrySign(_messageHash, _privateKey, out _);
        return true;
    }

    [Benchmark]
    public bool EcdsaVerify() => EcdsaSignatureAlgorithm.Verify(in _ecdsaSig, _messageHash, in _publicKey);

    [Benchmark]
    public bool SchnorrSign()
    {
        SchnorrSignatureAlgorithm.TrySign(_messageHash, _ecPrivateKey, _auxRand, out _);
        return true;
    }

    [Benchmark]
    public bool SchnorrVerify() => SchnorrSignatureAlgorithm.Verify(in _schnorrSig, _messageHash, in _xOnlyPublicKey);
}
