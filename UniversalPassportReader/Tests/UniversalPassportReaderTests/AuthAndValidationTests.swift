import XCTest
@testable import UniversalPassportReader

final class AuthAndValidationTests: XCTestCase {

    func testOIDEncodeDecodeRoundtrip() {
        let oids = [
            "0.4.0.127.0.7.2.2.4.2.4", // PACE-ECDH-GM-AES-256
            "1.2.840.113549.1.1.11",   // sha256WithRSAEncryption
            "2.23.136.1.1.2",          // id-icao-cscaMasterList
            "1.3.36.3.3.2.8.1.1.7"     // brainpoolP256r1
        ]
        for oid in oids {
            guard let encoded = ASN1Parser.encodeOID(oid),
                  let decoded = ASN1Parser.decodeOID(encoded) else {
                XCTFail("OID roundtrip failed for \(oid)")
                return
            }
            XCTAssertEqual(decoded, oid)
        }
    }

    func testSecurityInfosParserPrefersAES256ECDH() {
        let oid3DES = ASN1Parser.encodeOID("0.4.0.127.0.7.2.2.4.2.1")!
        let oidAES256 = ASN1Parser.encodeOID("0.4.0.127.0.7.2.2.4.2.4")!

        let entry1 = ASN1Parser.encodeTLV(
            tag: [0x30],
            value: ASN1Parser.encodeTLV(tag: [0x06], value: oid3DES)
                + ASN1Parser.encodeTLV(tag: [0x02], value: [0x02])
                + ASN1Parser.encodeTLV(tag: [0x02], value: [0x0C]) // P-256
        )
        let entry2 = ASN1Parser.encodeTLV(
            tag: [0x30],
            value: ASN1Parser.encodeTLV(tag: [0x06], value: oidAES256)
                + ASN1Parser.encodeTLV(tag: [0x02], value: [0x02])
                + ASN1Parser.encodeTLV(tag: [0x02], value: [0x0D]) // brainpoolP256r1
        )
        let cardAccess = ASN1Parser.encodeTLV(tag: [0x31], value: entry1 + entry2)

        let infos = SecurityInfosParser.parsePACEInfos(from: cardAccess)
        XCTAssertEqual(infos.count, 2)
        let best = SecurityInfosParser.selectBestPACEInfo(from: infos)
        XCTAssertEqual(best?.cipher, .aes256)
        XCTAssertEqual(best?.agreement, .ecdh)
        XCTAssertEqual(best?.parameterId, 13)
    }

    func testEFCOMParser() {
        let com = ASN1Parser.encodeTLV(
            tag: [0x60],
            value: ASN1Parser.encodeTLV(tag: [0x5F, 0x01], value: Array("0107".utf8))
                + ASN1Parser.encodeTLV(tag: [0x5F, 0x36], value: Array("040000".utf8))
                + ASN1Parser.encodeTLV(tag: [0x5C], value: [0x61, 0x75, 0x6B, 0x6F])
        )
        let info = SecurityInfosParser.parseEFCOM(from: com)
        XCTAssertEqual(info?.ldsVersion, "0107")
        XCTAssertTrue(info?.hasDataGroup(0x61) ?? false)
        XCTAssertTrue(info?.hasDataGroup(0x6F) ?? false)
        XCTAssertFalse(info?.hasDataGroup(0x6E) ?? true)
    }

    func testMRZValidationDetectsInvalidCheckDigits() {
        // Real ICAO Doc 9303 Part 3 sample TD3 passport (valid check digits!)
        let validL1 = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<"
        let validL2 = "L898902C36UTO7408122F1204159ZE184226B<<<<<10"
        let validParsed = MRZParser.parse(lines: [validL1, validL2])
        XCTAssertNotNil(validParsed)
        XCTAssertTrue(validParsed!.isValid, "ICAO sample TD3 MRZ must validate: \(validParsed!.checkDigitResults)")

        // Corrupt a single digit in DOB
        let badL2 = "L898902C36UTO7408132F1204159ZE184226B<<<<<10"
        let badParsed = MRZParser.parse(lines: [validL1, badL2])
        XCTAssertNotNil(badParsed)
        XCTAssertFalse(badParsed!.isValid)
        XCTAssertEqual(badParsed?.checkDigitResults["birthDate"], false)
    }

    func testISO9796_2ActiveAuthenticationVerification() {
        let challenge: [UInt8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        let m1: [UInt8] = Array(repeating: 0xAA, count: 40)

        // SHA-1 (trailer 0xBC)
        let sha1Block = [0x6A] + m1 + PassportCrypto.sha1(m1 + challenge) + [0xBC]
        XCTAssertTrue(ActiveAuthenticator.verifyISO9796_2(recovered: sha1Block, challenge: challenge))

        // SHA-256 (trailer 0x34 0xCC)
        let sha256Block = [0x6A] + m1 + PassportCrypto.sha256(m1 + challenge) + [0x34, 0xCC]
        XCTAssertTrue(ActiveAuthenticator.verifyISO9796_2(recovered: sha256Block, challenge: challenge))

        // Wrong challenge must fail
        let wrongChallenge: [UInt8] = [0xFF, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        XCTAssertFalse(ActiveAuthenticator.verifyISO9796_2(recovered: sha256Block, challenge: wrongChallenge))
    }

    func testPassiveAuthenticatorRejectsTamperedSOD() {
        let fakeSOD: [UInt8] = [0x77, 0x04, 0x30, 0x02, 0x05, 0x00]
        let res = PassiveAuthenticator.verify(sodBytes: fakeSOD, dataGroups: [1: [0x61, 0x00]])
        XCTAssertFalse(res.status.isVerified)
        if case .failed = res.status {
            // Expected
        } else {
            XCTFail("Expected .failed status for malformed EF.SOD")
        }
    }

    func testCSCAStoreStartsEmptyAndHandlesInvalidData() {
        let store = CSCACertificateStore()
        XCTAssertEqual(store.count, 0)
        XCTAssertFalse(store.addCertificate(derData: Data([0x01, 0x02, 0x03])))
        XCTAssertEqual(store.loadMasterList(cmsData: Data([0x30, 0x00])), 0)
        XCTAssertEqual(store.loadLDIF(ldifData: Data("dn: cn=test\n".utf8)), 0)
    }
}
