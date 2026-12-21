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

    func testCVCCertificateParserAndEACFlow() {
        let pkOID = ASN1Parser.encodeOID("0.4.0.127.0.7.2.2.2.2.3")! // id-TA-ECDSA-SHA-256
        let bodyContent =
            ASN1Parser.encodeTLV(tag: [0x5F, 0x29], value: [0x00]) + // CPI
            ASN1Parser.encodeTLV(tag: [0x42], value: Array("UTODV001".utf8)) + // CAR
            ASN1Parser.encodeTLV(tag: [0x7F, 0x49], value: ASN1Parser.encodeTLV(tag: [0x06], value: pkOID)) + // Public Key
            ASN1Parser.encodeTLV(tag: [0x5F, 0x20], value: Array("UTOIS001".utf8)) + // CHR
            ASN1Parser.encodeTLV(tag: [0x7F, 0x4C], value: ASN1Parser.encodeTLV(tag: [0x06], value: pkOID) + ASN1Parser.encodeTLV(tag: [0x53], value: [0x03]))
        let bodyTLV = ASN1Parser.encodeTLV(tag: [0x7F, 0x4E], value: bodyContent)
        let sigTLV = ASN1Parser.encodeTLV(tag: [0x5F, 0x37], value: [UInt8](repeating: 0xAA, count: 64))
        let cvcDER = ASN1Parser.encodeTLV(tag: [0x7F, 0x21], value: bodyTLV + sigTLV)

        guard let parsedCVC = CVCCertificate.parse(der: cvcDER) else {
            XCTFail("Failed to parse valid CVC certificate")
            return
        }
        XCTAssertEqual(String(bytes: parsedCVC.authorityReference, encoding: .ascii), "UTODV001")
        XCTAssertEqual(String(bytes: parsedCVC.holderReference, encoding: .ascii), "UTOIS001")
        XCTAssertEqual(parsedCVC.publicKeyOID, "0.4.0.127.0.7.2.2.2.2.3")
        XCTAssertNotNil(parsedCVC.chat)

        // Generate temporary runtime P-256 keypair and simulate full Terminal Authentication
        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256
        ]
        var err: Unmanaged<CFError>?
        guard let privKey = SecKeyCreateRandomKey(keyAttrs as CFDictionary, &err),
              let pubKey = SecKeyCopyPublicKey(privKey),
              let pubData = SecKeyCopyExternalRepresentation(pubKey, &err) else {
            XCTFail("Failed to generate temporary EC keypair")
            return
        }
        let creds = EACCredentials(certificateChain: [parsedCVC], terminalPrivateKey: privKey)
        let dg14 = DG14SecurityInfos(
            chipAuthInfos: [],
            chipAuthPublicKeys: [],
            terminalAuthInfos: [TerminalAuthenticationInfo(oid: "0.4.0.127.0.7.2.2.2", version: 1)]
        )
        let idPICC = [UInt8](repeating: 0x11, count: 32)
        let challenge: [UInt8] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        var sentINS: [UInt8] = []
        var capturedSig: [UInt8] = []

        let exp = expectation(description: "TA simulation")
        TerminalAuthentication.perform(
            credentials: creds,
            dg14: dg14,
            idPICC: idPICC,
            sendAPDU: { cmd, cb in
                sentINS.append(cmd.ins)
                if cmd.ins == 0x84 {
                    cb(APDUResponse(data: challenge, sw1: 0x90, sw2: 0x00), nil)
                } else if cmd.ins == 0x82 {
                    capturedSig = cmd.data
                    cb(APDUResponse(data: [], sw1: 0x90, sw2: 0x00), nil)
                } else {
                    cb(APDUResponse(data: [], sw1: 0x90, sw2: 0x00), nil)
                }
            },
            completion: { result in
                XCTAssertEqual(result.status, .passed)
                XCTAssertEqual(sentINS, [0x22, 0x2A, 0x22, 0x84, 0x82])
                XCTAssertEqual(capturedSig.count, 64, "ECDSA P-256 TR-03110 signature must be raw r||s (64 bytes)")
                let digest = PassportCrypto.sha256(idPICC + challenge)
                let ok = PassportCrypto.ecdsaVerifyDigest(
                    curveId: 12,
                    pubUncompressed: [UInt8](pubData as Data),
                    digest: digest,
                    sigR: Array(capturedSig[0..<32]),
                    sigS: Array(capturedSig[32..<64])
                )
                XCTAssertTrue(ok, "Simulated TA signature must verify against terminal public key")
                exp.fulfill()
            }
        )
        wait(for: [exp], timeout: 5.0)
    }

    func testDG14ParserAndChipAuthSimulation() {
        let caInfoOID = ASN1Parser.encodeOID("0.4.0.127.0.7.2.2.3.2.4")! // id-CA-ECDH-AES-CBC-CMAC-256
        let caPKOID = ASN1Parser.encodeOID("0.4.0.127.0.7.2.2.1.2")!   // id-PK-ECDH
        let ecOID = ASN1Parser.encodeOID("1.2.840.10045.2.1")!
        let p256OID = ASN1Parser.encodeOID("1.2.840.10045.3.1.7")!
        let taOID = ASN1Parser.encodeOID("0.4.0.127.0.7.2.2.2")!

        guard let chipKeypair = PassportCrypto.ecdhGenerateKeypair(curveId: 12) else {
            XCTFail("Failed to generate chip EC keypair")
            return
        }

        let spki = ASN1Parser.encodeTLV(
            tag: [0x30],
            value: ASN1Parser.encodeTLV(
                tag: [0x30],
                value: ASN1Parser.encodeTLV(tag: [0x06], value: ecOID) + ASN1Parser.encodeTLV(tag: [0x06], value: p256OID)
            ) + ASN1Parser.encodeTLV(tag: [0x03], value: [0x00] + chipKeypair.pubUncompressed)
        )
        let caInfoEntry = ASN1Parser.encodeTLV(
            tag: [0x30],
            value: ASN1Parser.encodeTLV(tag: [0x06], value: caInfoOID)
                + ASN1Parser.encodeTLV(tag: [0x02], value: [0x02])
                + ASN1Parser.encodeTLV(tag: [0x02], value: [0x01])
        )
        let caPKEntry = ASN1Parser.encodeTLV(
            tag: [0x30],
            value: ASN1Parser.encodeTLV(tag: [0x06], value: caPKOID)
                + spki
                + ASN1Parser.encodeTLV(tag: [0x02], value: [0x01])
        )
        let taEntry = ASN1Parser.encodeTLV(
            tag: [0x30],
            value: ASN1Parser.encodeTLV(tag: [0x06], value: taOID)
                + ASN1Parser.encodeTLV(tag: [0x02], value: [0x01])
        )
        let dg14Bytes = ASN1Parser.encodeTLV(
            tag: [0x6E],
            value: ASN1Parser.encodeTLV(tag: [0x31], value: caInfoEntry + caPKEntry + taEntry)
        )

        let parsed = SecurityInfosParser.parseDG14(dg14Bytes)
        XCTAssertEqual(parsed.chipAuthInfos.count, 1)
        XCTAssertEqual(parsed.chipAuthPublicKeys.count, 1)
        XCTAssertEqual(parsed.terminalAuthInfos.count, 1)
        XCTAssertEqual(parsed.chipAuthInfos[0].cipher, .aes256)
        XCTAssertEqual(parsed.chipAuthPublicKeys[0].curveId, 12)

        let exp = expectation(description: "CA simulation")
        ChipAuthentication.perform(
            dg14: parsed,
            sendAPDU: { cmd, cb in
                XCTAssertEqual(cmd.ins, 0x22)
                XCTAssertEqual(cmd.p1, 0x41)
                XCTAssertEqual(cmd.p2, 0xA6)
                cb(APDUResponse(data: [], sw1: 0x90, sw2: 0x00), nil)
            },
            completion: { result in
                switch result {
                case .success(let session):
                    XCTAssertEqual(session.result.status, .passed)
                    XCTAssertEqual(session.channel.cipher, .aes256)
                    XCTAssertEqual(session.idPICC.count, 32)
                case .failure(let err):
                    XCTFail("CA failed: \(err.details)")
                }
                exp.fulfill()
            }
        )
        wait(for: [exp], timeout: 5.0)
    }
}
