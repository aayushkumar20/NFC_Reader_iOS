import XCTest
@testable import UniversalPassportReader

final class CryptoTests: XCTestCase {

    func testCheckDigitCalculation() {
        XCTAssertEqual(PassportCrypto.mrzCheckDigit("L898902C3"), "6")
        XCTAssertEqual(PassportCrypto.mrzCheckDigit("690827"), "8")
        XCTAssertEqual(PassportCrypto.mrzCheckDigit("190223"), "7")
    }

    func testPadding() {
        let original: [UInt8] = [0x01, 0x02, 0x03]
        let padded = PassportCrypto.padISO9797(original)
        XCTAssertEqual(padded.count % 8, 0)
        XCTAssertEqual(padded[3], 0x80)
        XCTAssertEqual(PassportCrypto.unpadISO9797(padded), original)

        let padded16 = PassportCrypto.padISO9797(original, blockSize: 16)
        XCTAssertEqual(padded16.count, 16)
        XCTAssertEqual(PassportCrypto.unpadISO9797(padded16), original)
    }

    func testKeyDerivationAndOddParity() {
        let (kEnc, kMac) = PassportCrypto.deriveBACKeys(docNumber: "L898902C3", dob: "690827", doe: "190223")
        XCTAssertEqual(kEnc.count, 16)
        XCTAssertEqual(kMac.count, 16)
        XCTAssertNotEqual(kEnc, kMac)
        for byte in kEnc + kMac {
            XCTAssertEqual(byte.nonzeroBitCount % 2, 1, "DES key byte must have odd parity")
        }
    }

    func testRFC4493AESCMACVectors() {
        // RFC 4493 §4 official AES-128 CMAC test vectors
        let key = PassportCrypto.hexToBytes("2b7e151628aed2a6abf7158809cf4f3c")!

        // Example 1: Empty message
        XCTAssertEqual(
            PassportCrypto.bytesToHex(PassportCrypto.aesCMAC([], key: key)),
            "BB1D6929E95937287FA37D129B756746"
        )

        // Example 2: 16-byte message
        let msg16 = PassportCrypto.hexToBytes("6bc1bee22e409f96e93d7e117393172a")!
        XCTAssertEqual(
            PassportCrypto.bytesToHex(PassportCrypto.aesCMAC(msg16, key: key)),
            "070A16B46B4D4144F79BDD9DD04A287C"
        )

        // Example 3: 40-byte message
        let msg40 = PassportCrypto.hexToBytes("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411")!
        XCTAssertEqual(
            PassportCrypto.bytesToHex(PassportCrypto.aesCMAC(msg40, key: key)),
            "DFA66747DE9AE63030CA32611497C827"
        )

        // Example 4: 64-byte message
        let msg64 = PassportCrypto.hexToBytes(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"
        )!
        XCTAssertEqual(
            PassportCrypto.bytesToHex(PassportCrypto.aesCMAC(msg64, key: key)),
            "51F0BEBF7E3B9D92FC49741779363CFE"
        )
    }

    func testAESCBCRoundtripAllKeySizes() {
        let iv = [UInt8](repeating: 0x11, count: 16)
        let plaintext = Array("Hello ICAO Doc 9303 PACE AES!!00".utf8) // 32 bytes
        for keyLen in [16, 24, 32] {
            let key = [UInt8](repeating: 0x42, count: keyLen)
            guard let ct = PassportCrypto.encryptAESCBC(key: key, iv: iv, data: plaintext),
                  let pt = PassportCrypto.decryptAESCBC(key: key, iv: iv, data: ct) else {
                XCTFail("AES-\(keyLen * 8) CBC roundtrip failed")
                return
            }
            XCTAssertEqual(pt, plaintext)
        }
    }

    func testAllICAOCurveParameters() {
        let curveIDs = [12, 13, 15, 16, 17, 18, 19]
        for id in curveIDs {
            XCTAssertTrue(PassportCrypto.verifyCurveParameters(curveId: id), "Curve ID \(id) failed n*G == infinity")
        }
    }

    func testPACEECDHGMSimulationNISTAndBrainpool() {
        for curveId in [12, 13] { // NIST P-256 and brainpoolP256r1
            let nonceS = Array(0..<16).map { UInt8($0 + 1) }

            // Phase 1: Mapping key exchange
            guard let pcdMap = PassportCrypto.ecdhGenerateKeypair(curveId: curveId),
                  let piccMap = PassportCrypto.ecdhGenerateKeypair(curveId: curveId) else {
                XCTFail("Keypair generation failed for curve \(curveId)")
                return
            }

            // Phase 2: Both sides derive mapped generator G' and ephemeral keypairs
            guard let pcdEph = PassportCrypto.paceECDHGMStep2(
                curveId: curveId, nonceS: nonceS, skMap: pcdMap.priv, pkPICCMap: piccMap.pubUncompressed
            ),
                  let piccEph = PassportCrypto.paceECDHGMStep2(
                curveId: curveId, nonceS: nonceS, skMap: piccMap.priv, pkPICCMap: pcdMap.pubUncompressed
            ) else {
                XCTFail("PACE-ECDH-GM step 2 failed for curve \(curveId)")
                return
            }

            // Phase 3: Shared secret must match on both sides
            guard let secretPCD = PassportCrypto.paceECDHComputeSecret(
                curveId: curveId, skEph: pcdEph.skEph, pkPICCEph: piccEph.pkPCDEph
            ),
                  let secretPICC = PassportCrypto.paceECDHComputeSecret(
                curveId: curveId, skEph: piccEph.skEph, pkPICCEph: pcdEph.pkPCDEph
            ) else {
                XCTFail("PACE-ECDH-GM shared secret failed for curve \(curveId)")
                return
            }

            XCTAssertEqual(secretPCD, secretPICC, "PACE-ECDH-GM secrets must match for curve \(curveId)")
            XCTAssertEqual(secretPCD.count, 32)
        }
    }

    func testPACEDHGMSimulationMODP1024() {
        let groupId = 1
        let nonceS = Array(0..<16).map { UInt8($0 + 5) }

        guard let pcdMap = PassportCrypto.dhGenerateKeypair(groupId: groupId),
              let piccMap = PassportCrypto.dhGenerateKeypair(groupId: groupId),
              let pcdEph = PassportCrypto.paceDHGMStep2(
                groupId: groupId, nonceS: nonceS, skMap: pcdMap.priv, pkPICCMap: piccMap.pubKey
              ),
              let piccEph = PassportCrypto.paceDHGMStep2(
                groupId: groupId, nonceS: nonceS, skMap: piccMap.priv, pkPICCMap: pcdMap.pubKey
              ),
              let secretPCD = PassportCrypto.paceDHComputeSecret(
                groupId: groupId, skEph: pcdEph.skEph, pkPICCEph: piccEph.pkPCDEph
              ),
              let secretPICC = PassportCrypto.paceDHComputeSecret(
                groupId: groupId, skEph: piccEph.skEph, pkPICCEph: pcdEph.pkPCDEph
              ) else {
            XCTFail("PACE-DH-GM simulation failed")
            return
        }
        XCTAssertEqual(secretPCD, secretPICC)
    }

    func testSecureMessagingWrapUnwrap3DESAndAES256() {
        let configs: [(SecureMessagingCipher, Int)] = [(.tripleDES, 16), (.aes256, 32)]
        for (cipher, keyLen) in configs {
            let kEnc = [UInt8](repeating: 0x31, count: keyLen)
            let kMac = [UInt8](repeating: 0x73, count: keyLen)
            let ssc = [UInt8](repeating: 0x00, count: cipher.blockSize)

            let sender = SecureMessagingChannel(cipher: cipher, kEnc: kEnc, kMac: kMac, ssc: ssc)
            let cmd = APDUCommand(cla: 0x00, ins: 0xA4, p1: 0x02, p2: 0x0C, data: [0x01, 0x01], le: nil)
            guard let wrapped = sender.wrapCommand(cmd) else {
                XCTFail("Failed to wrap command for \(cipher.rawValue)")
                return
            }
            XCTAssertEqual(wrapped.cla, 0x0C)
            XCTAssertFalse(wrapped.data.isEmpty)

            // Craft valid response with encrypted payload + DO99 + DO8E matching sender's next SSC
            sender.incrementSSC()
            let plainResp: [UInt8] = [0x61, 0x02, 0xAA, 0xBB]
            let paddedResp = PassportCrypto.padISO9797(plainResp, blockSize: cipher.blockSize)
            let iv = sender.computeIV()!
            let encResp: [UInt8]
            if cipher == .tripleDES {
                encResp = PassportCrypto.encrypt3DESCBC(key: kEnc, iv: iv, data: paddedResp)!
            } else {
                encResp = PassportCrypto.encryptAESCBC(key: kEnc, iv: iv, data: paddedResp)!
            }
            let do87 = ASN1Parser.encodeTLV(tag: [0x87], value: [0x01] + encResp)
            let do99: [UInt8] = [0x99, 0x02, 0x90, 0x00]
            let mac = sender.computeMAC(data: sender.ssc + do87 + do99)
            let do8E = [0x8E, 0x08] + mac

            // Reset SSC to before response unwrap
            let receiver = SecureMessagingChannel(cipher: cipher, kEnc: kEnc, kMac: kMac, ssc: ssc)
            receiver.incrementSSC()
            guard let unwrapped = receiver.unwrapResponse(data: do87 + do99 + do8E, sw1: 0x90, sw2: 0x00) else {
                XCTFail("Failed to unwrap valid response for \(cipher.rawValue)")
                return
            }
            XCTAssertEqual(unwrapped.data, plainResp)
            XCTAssertTrue(unwrapped.isSuccess)

            // Empty DO87 must not crash
            let badReceiver = SecureMessagingChannel(cipher: cipher, kEnc: kEnc, kMac: kMac, ssc: ssc)
            badReceiver.incrementSSC()
            XCTAssertNil(badReceiver.unwrapResponse(data: [0x87, 0x00, 0x99, 0x02, 0x90, 0x00, 0x8E, 0x08] + mac, sw1: 0x90, sw2: 0x00))
        }
    }

    func testHexToBytes() {
        let validHex = "00112233AABBCC"
        let bytes = PassportCrypto.hexToBytes(validHex)
        XCTAssertNotNil(bytes)
        XCTAssertEqual(bytes?.count, 7)
        XCTAssertEqual(bytes?[0], 0x00)
        XCTAssertEqual(bytes?[4], 0xAA)
        XCTAssertNil(PassportCrypto.hexToBytes("0011223"))
    }
}
