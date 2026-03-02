using BtcSharp.Secp256k1;
using BtcSharp.Secp256k1.Signature;
using FluentAssertions;
using Xunit;

namespace BtcSharp.Secp256k1.Tests;

public class SchnorrSignatureTests
{
    // ========================================================================
    // Signing tests (vectors 0-3): sign with secret key, aux_rand, message
    // and verify the produced signature matches the expected signature.
    // ========================================================================

    [Theory]
    [InlineData(
        "0000000000000000000000000000000000000000000000000000000000000003",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")]
    [InlineData(
        "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A")]
    [InlineData(
        "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
        "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
        "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
        "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7")]
    [InlineData(
        "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3")]
    public void Sign_ProducesExpectedSignature(string secretKeyHex, string auxRandHex, string messageHex, string expectedSigHex)
    {
        var secretKeyBytes = Convert.FromHexString(secretKeyHex);
        var auxRandBytes = Convert.FromHexString(auxRandHex);
        var messageBytes = Convert.FromHexString(messageHex);
        var expectedSigBytes = Convert.FromHexString(expectedSigHex);

        ECPrivateKey.TryCreate(secretKeyBytes, out var privateKey).Should().BeTrue("secret key should be valid");

        var result = SchnorrSignatureAlgorithm.TrySign(messageBytes, privateKey!, auxRandBytes, out var signature);

        result.Should().BeTrue("signing should succeed");
        signature.ToBytes().Should().Equal(expectedSigBytes, "signature should match the BIP-340 test vector");

        privateKey!.Dispose();
    }

    // ========================================================================
    // Verification tests for valid signatures (vectors 0-4):
    // parse the public key, message, and signature, then verify TRUE.
    // ========================================================================

    [Theory]
    [InlineData(
        "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")]
    [InlineData(
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A")]
    [InlineData(
        "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
        "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
        "5831AAEED7B44BB74E5EAB94BA9D4294C49BCF2A60728D8B4C200F50DD313C1BAB745879A5AD954A72C45A91C3A51D3C7ADEA98D82F8481E0E1E03674A6F3FB7")]
    [InlineData(
        "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "7EB0509757E246F19449885651611CB965ECC1A187DD51B64FDA1EDC9637D5EC97582B9CB13DB3933705B32BA982AF5AF25FD78881EBB32771FC5922EFC66EA3")]
    [InlineData(
        "D69C3509BB99E412E68B0FE8544E72837DFA30746D8BE2AA65975F29D22DC7B9",
        "4DF3C3F68FCC83B27E9D42C90431A72499F17875C81A599B566C9889B9696703",
        "00000000000000000000003B78CE563F89A0ED9414F5AA28AD0D96D6795F9C6376AFB1548AF603B3EB45C9F8207DEE1060CB71C04E80F593060B07D28308D7F4")]
    public void Verify_ValidSignature_ReturnsTrue(string publicKeyHex, string messageHex, string signatureHex)
    {
        var pubKeyBytes = Convert.FromHexString(publicKeyHex);
        var messageBytes = Convert.FromHexString(messageHex);
        var sigBytes = Convert.FromHexString(signatureHex);

        ECXOnlyPublicKey.TryParse(pubKeyBytes, out var publicKey).Should().BeTrue("public key should parse successfully");
        SchnorrSignature.TryParse(sigBytes, out var signature).Should().BeTrue("signature should parse successfully");

        var result = SchnorrSignatureAlgorithm.Verify(in signature, messageBytes, in publicKey!);

        result.Should().BeTrue("signature should verify as valid per BIP-340 test vector");
    }

    // ========================================================================
    // Verification tests for invalid signatures (vectors 5-14):
    // Parsing may fail (e.g., invalid public key or invalid signature components).
    // If parsing succeeds, Verify should return FALSE.
    // ========================================================================

    [Fact]
    public void Verify_Vector5_PublicKeyNotOnCurve_FailsParsingOrVerification()
    {
        // Vector 5: public key not on the curve
        var pubKeyBytes = Convert.FromHexString("EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34");
        var messageBytes = Convert.FromHexString("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89");
        var sigBytes = Convert.FromHexString("6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B");

        // TryParse may return false or throw an exception for an x-coordinate not on the curve.
        // Either outcome correctly rejects the invalid public key.
        bool pubKeyParsed;
        ECXOnlyPublicKey? publicKey;
        try
        {
            pubKeyParsed = ECXOnlyPublicKey.TryParse(pubKeyBytes, out publicKey);
        }
        catch (ArgumentException)
        {
            // The implementation throws when no valid y-coordinate exists for the given x.
            // This is an acceptable rejection of the invalid public key.
            return;
        }

        if (!pubKeyParsed)
        {
            // Parsing returned false, which is also a valid rejection.
            return;
        }

        // If parsing somehow succeeds, verification must still fail
        SchnorrSignature.TryParse(sigBytes, out var signature).Should().BeTrue();
        var result = SchnorrSignatureAlgorithm.Verify(in signature, messageBytes, in publicKey!);
        result.Should().BeFalse("signature should not verify for a public key not on the curve");
    }

    [Theory]
    [InlineData(
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "FFF97BD5755EEEA420453A14355235D382F6472F8568A18B2F057A14602975563CC27944640AC607CD107AE10923D9EF7A73C643E166BE5EBEAFA34B1AC553E2",
        "has_even_y(R) is false")]
    [InlineData(
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "1FA62E331EDBC21C394792D2AB1100A7B432B013DF3F6FF4F99FCB33E0E1515F28890B3EDB6E7189B630448B515CE4F8622A954CFE545735AAEA5134FCCDB2BD",
        "negated message")]
    [InlineData(
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769961764B3AA9B2FFCB6EF947B6887A226E8D7C93E00C5ED0C1834FF0D0C2E6DA6",
        "negated s value")]
    [InlineData(
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "0000000000000000000000000000000000000000000000000000000000000000123DDA8328AF9C23A94C1FEECFD123BA4FB73476F0D594DCB65C6425BD186051",
        "sG - eP is infinite. Test fails in single verification if has_even_y(inf) is defined as true and x(inf) as 0")]
    [InlineData(
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "00000000000000000000000000000000000000000000000000000000000000017615FBAF5AE28864013C099742DEADB4DBA87F11AC6754F93780D5A1837CF197",
        "sG - eP is infinite. Test fails in single verification if has_even_y(inf) is defined as true and x(inf) as 1")]
    [InlineData(
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "4A298DACAE57395A15D0795DDBFD1DCB564DA82B0F269BC70A74F8220429BA1D69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B",
        "sig[0:32] is not an X coordinate on the curve")]
    public void Verify_InvalidSignature_ReturnsFalse(string publicKeyHex, string messageHex, string signatureHex, string comment)
    {
        // Vectors 6-11: public key and signature parse fine, but verification must return false
        var pubKeyBytes = Convert.FromHexString(publicKeyHex);
        var messageBytes = Convert.FromHexString(messageHex);
        var sigBytes = Convert.FromHexString(signatureHex);

        ECXOnlyPublicKey.TryParse(pubKeyBytes, out var publicKey).Should().BeTrue("public key should parse for this vector");
        SchnorrSignature.TryParse(sigBytes, out var signature).Should().BeTrue("signature should parse for this vector");

        var result = SchnorrSignatureAlgorithm.Verify(in signature, messageBytes, in publicKey!);

        result.Should().BeFalse($"verification should fail: {comment}");
    }

    [Fact]
    public void Verify_Vector12_SignatureRxEqualsFieldSize_FailsParsingOrVerification()
    {
        // Vector 12: sig[0:32] is equal to field size (>= p), so R.x is invalid
        var pubKeyBytes = Convert.FromHexString("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659");
        var messageBytes = Convert.FromHexString("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89");
        var sigBytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F69E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B");

        var sigParsed = SchnorrSignature.TryParse(sigBytes, out var signature);

        if (!sigParsed)
        {
            // TryParse correctly rejects R.x >= field size
            sigParsed.Should().BeFalse("sig[0:32] equal to field size should be rejected at parse time");
            return;
        }

        // If parsing passes, verification must still fail
        ECXOnlyPublicKey.TryParse(pubKeyBytes, out var publicKey).Should().BeTrue();
        var result = SchnorrSignatureAlgorithm.Verify(in signature, messageBytes, in publicKey!);
        result.Should().BeFalse("sig[0:32] equal to field size should fail verification");
    }

    [Fact]
    public void Verify_Vector13_SignatureSEqualsCurveOrder_FailsParsingOrVerification()
    {
        // Vector 13: sig[32:64] is equal to curve order (>= n), so s is invalid
        var pubKeyBytes = Convert.FromHexString("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659");
        var messageBytes = Convert.FromHexString("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89");
        var sigBytes = Convert.FromHexString("6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E177769FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");

        var sigParsed = SchnorrSignature.TryParse(sigBytes, out var signature);

        if (!sigParsed)
        {
            // TryParse correctly rejects s >= curve order
            sigParsed.Should().BeFalse("sig[32:64] equal to curve order should be rejected at parse time");
            return;
        }

        // If parsing passes, verification must still fail
        ECXOnlyPublicKey.TryParse(pubKeyBytes, out var publicKey).Should().BeTrue();
        var result = SchnorrSignatureAlgorithm.Verify(in signature, messageBytes, in publicKey!);
        result.Should().BeFalse("sig[32:64] equal to curve order should fail verification");
    }

    [Fact]
    public void Verify_Vector14_PublicKeyExceedsFieldSize_FailsParsingOrVerification()
    {
        // Vector 14: public key is not a valid X coordinate because it exceeds the field size
        var pubKeyBytes = Convert.FromHexString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC30");
        var messageBytes = Convert.FromHexString("243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89");
        var sigBytes = Convert.FromHexString("6CFF5C3BA86C69EA4B7376F31A9BCB4F74C1976089B2D9963DA2E5543E17776969E89B4C5564D00349106B8497785DD7D1D713A8AE82B32FA79D5F7FC407D39B");

        var pubKeyParsed = ECXOnlyPublicKey.TryParse(pubKeyBytes, out var publicKey);

        if (!pubKeyParsed)
        {
            // TryParse correctly rejects x-coordinate >= field size
            pubKeyParsed.Should().BeFalse("public key exceeding field size should be rejected at parse time");
            return;
        }

        // If parsing somehow passes, verification must still fail
        SchnorrSignature.TryParse(sigBytes, out var signature).Should().BeTrue();
        var result = SchnorrSignatureAlgorithm.Verify(in signature, messageBytes, in publicKey!);
        result.Should().BeFalse("public key exceeding field size should fail verification");
    }

    // ========================================================================
    // Additional signing + verification round-trip tests
    // ========================================================================

    [Theory]
    [InlineData(
        "0000000000000000000000000000000000000000000000000000000000000003",
        "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000")]
    [InlineData(
        "B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF",
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "0000000000000000000000000000000000000000000000000000000000000001",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89")]
    [InlineData(
        "C90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B14E5C9",
        "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
        "C87AA53824B4D7AE2EB035A2B5BBBCCC080E76CDC6D1692C4B0B62D798E6D906",
        "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C")]
    [InlineData(
        "0B432B2677937381AEF05BB02A66ECD012773062CF3FA2549E44F58ED2401710",
        "25D1DFF95105F5253C4022F628A996AD3A0D95FBF21D468A1B33F8C160D8F517",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF")]
    public void SignAndVerify_RoundTrip_Succeeds(string secretKeyHex, string publicKeyHex, string auxRandHex, string messageHex)
    {
        var secretKeyBytes = Convert.FromHexString(secretKeyHex);
        var pubKeyBytes = Convert.FromHexString(publicKeyHex);
        var auxRandBytes = Convert.FromHexString(auxRandHex);
        var messageBytes = Convert.FromHexString(messageHex);

        ECPrivateKey.TryCreate(secretKeyBytes, out var privateKey).Should().BeTrue();
        ECXOnlyPublicKey.TryParse(pubKeyBytes, out var publicKey).Should().BeTrue();

        var signResult = SchnorrSignatureAlgorithm.TrySign(messageBytes, privateKey!, auxRandBytes, out var signature);
        signResult.Should().BeTrue("signing should succeed");

        var verifyResult = SchnorrSignatureAlgorithm.Verify(in signature, messageBytes, in publicKey!);
        verifyResult.Should().BeTrue("signature should verify against the corresponding public key");

        privateKey!.Dispose();
    }

    // ========================================================================
    // Edge case: tampered message should fail verification
    // ========================================================================

    [Fact]
    public void Verify_TamperedMessage_ReturnsFalse()
    {
        var secretKeyBytes = Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000003");
        var pubKeyBytes = Convert.FromHexString("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9");
        var auxRandBytes = Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000000");
        var messageBytes = Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000000");

        ECPrivateKey.TryCreate(secretKeyBytes, out var privateKey).Should().BeTrue();
        ECXOnlyPublicKey.TryParse(pubKeyBytes, out var publicKey).Should().BeTrue();

        SchnorrSignatureAlgorithm.TrySign(messageBytes, privateKey!, auxRandBytes, out var signature).Should().BeTrue();

        // Tamper with the message (flip one bit)
        var tamperedMessage = Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000001");

        var result = SchnorrSignatureAlgorithm.Verify(in signature, tamperedMessage, in publicKey!);
        result.Should().BeFalse("signature should not verify against a tampered message");

        privateKey!.Dispose();
    }

    // ========================================================================
    // Edge case: wrong public key should fail verification
    // ========================================================================

    [Fact]
    public void Verify_WrongPublicKey_ReturnsFalse()
    {
        var secretKeyBytes = Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000003");
        var auxRandBytes = Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000000");
        var messageBytes = Convert.FromHexString("0000000000000000000000000000000000000000000000000000000000000000");

        ECPrivateKey.TryCreate(secretKeyBytes, out var privateKey).Should().BeTrue();

        SchnorrSignatureAlgorithm.TrySign(messageBytes, privateKey!, auxRandBytes, out var signature).Should().BeTrue();

        // Use a different public key (from vector 1)
        var wrongPubKeyBytes = Convert.FromHexString("DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659");
        ECXOnlyPublicKey.TryParse(wrongPubKeyBytes, out var wrongPublicKey).Should().BeTrue();

        var result = SchnorrSignatureAlgorithm.Verify(in signature, messageBytes, in wrongPublicKey!);
        result.Should().BeFalse("signature should not verify against a different public key");

        privateKey!.Dispose();
    }

    // ========================================================================
    // BIP-340 vectors 15-18: variable-length messages
    // ========================================================================

    [Theory]
    [InlineData(
        "0340034003400340034003400340034003400340034003400340034003400340",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "",
        "71535DB165ECD9FBBC046E5FFAEA61186BB6AD436732FCCC25291A55895464CF6069CE26BF03466228F19A3A62DB8A649F2D560FAC652827D1AF0574E427AB63")]
    [InlineData(
        "0340034003400340034003400340034003400340034003400340034003400340",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "11",
        "08A20A0AFEF64124649232E0693C583AB1B9934AE63B4C3511F3AE1134C6A303EA3173BFEA6683BD101FA5AA5DBC1996FE7CACFC5A577D33EC14564CEC2BACBF")]
    [InlineData(
        "0340034003400340034003400340034003400340034003400340034003400340",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0102030405060708090A0B0C0D0E0F1011",
        "5130F39A4059B43BC7CAC09A19ECE52B5D8699D1A71E3C52DA9AFDB6B50AC370C4A482B77BF960F8681540E25B6771ECE1E5A37FD80E5A51897C5566A97EA5A5")]
    [InlineData(
        "0340034003400340034003400340034003400340034003400340034003400340",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "99999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999",
        "403B12B0D8555A344175EA7EC746566303321E5DBFA8BE6F091635163ECA79A8585ED3E3170807E7C03B720FC54C7B23897FCBA0E9D0B4A06894CFD249F22367")]
    public void Sign_VariableLengthMessage_ProducesExpectedSignature(string secretKeyHex, string auxRandHex, string messageHex, string expectedSigHex)
    {
        var secretKeyBytes = Convert.FromHexString(secretKeyHex);
        var auxRandBytes = Convert.FromHexString(auxRandHex);
        var messageBytes = Convert.FromHexString(messageHex);
        var expectedSigBytes = Convert.FromHexString(expectedSigHex);

        ECPrivateKey.TryCreate(secretKeyBytes, out var privateKey).Should().BeTrue("secret key should be valid");

        var result = SchnorrSignatureAlgorithm.TrySign(messageBytes, privateKey!, auxRandBytes, out var signature);

        result.Should().BeTrue("signing should succeed");
        signature.ToBytes().Should().Equal(expectedSigBytes, "signature should match the BIP-340 test vector");

        privateKey!.Dispose();
    }

    [Theory]
    [InlineData(
        "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
        "",
        "71535DB165ECD9FBBC046E5FFAEA61186BB6AD436732FCCC25291A55895464CF6069CE26BF03466228F19A3A62DB8A649F2D560FAC652827D1AF0574E427AB63")]
    [InlineData(
        "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
        "11",
        "08A20A0AFEF64124649232E0693C583AB1B9934AE63B4C3511F3AE1134C6A303EA3173BFEA6683BD101FA5AA5DBC1996FE7CACFC5A577D33EC14564CEC2BACBF")]
    [InlineData(
        "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
        "0102030405060708090A0B0C0D0E0F1011",
        "5130F39A4059B43BC7CAC09A19ECE52B5D8699D1A71E3C52DA9AFDB6B50AC370C4A482B77BF960F8681540E25B6771ECE1E5A37FD80E5A51897C5566A97EA5A5")]
    [InlineData(
        "778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117",
        "99999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999",
        "403B12B0D8555A344175EA7EC746566303321E5DBFA8BE6F091635163ECA79A8585ED3E3170807E7C03B720FC54C7B23897FCBA0E9D0B4A06894CFD249F22367")]
    public void Verify_VariableLengthMessage_ValidSignature_ReturnsTrue(string publicKeyHex, string messageHex, string signatureHex)
    {
        var pubKeyBytes = Convert.FromHexString(publicKeyHex);
        var messageBytes = Convert.FromHexString(messageHex);
        var sigBytes = Convert.FromHexString(signatureHex);

        ECXOnlyPublicKey.TryParse(pubKeyBytes, out var publicKey).Should().BeTrue("public key should parse successfully");
        SchnorrSignature.TryParse(sigBytes, out var signature).Should().BeTrue("signature should parse successfully");

        var result = SchnorrSignatureAlgorithm.Verify(in signature, messageBytes, in publicKey!);

        result.Should().BeTrue("signature should verify as valid per BIP-340 test vector");
    }
}
