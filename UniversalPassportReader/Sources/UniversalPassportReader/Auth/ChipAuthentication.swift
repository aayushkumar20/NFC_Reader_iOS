import Foundation

public enum ChipAuthStatus: Equatable {
    case passed
    case failed(String)
    case notSupported
    case notPerformed

    public var isPassed: Bool {
        if case .passed = self { return true }
        return false
    }

    public var displayText: String {
        switch self {
        case .passed: return "PASSED"
        case .failed: return "FAILED"
        case .notSupported: return "N/A"
        case .notPerformed: return "NOT RUN"
        }
    }
}

public struct ChipAuthResult: Equatable, Error {
    public let status: ChipAuthStatus
    public let protocolName: String?
    public let details: String

    public init(status: ChipAuthStatus, protocolName: String? = nil, details: String = "") {
        self.status = status
        self.protocolName = protocolName
        self.details = details
    }

    public static let notPerformed = ChipAuthResult(status: .notPerformed, details: "Chip Authentication was not run.")
    public static let notSupported = ChipAuthResult(status: .notSupported, details: "Chip does not expose Chip Authentication in EF.DG14.")
}

public struct ChipAuthSession {
    public let channel: SecureMessagingChannel
    /// Identifier passed into Terminal Authentication (x-coord of PCD CA ephemeral public key for ECDH, or raw PK for DH).
    public let idPICC: [UInt8]
    public let result: ChipAuthResult
}

/// Implements EAC Chip Authentication (CA) per BSI TR-03110 Part 1 / ICAO Doc 9303 Part 11.
public enum ChipAuthentication {

    public static func selectBestPair(from dg14: DG14SecurityInfos) -> (info: ChipAuthenticationInfo, pubKey: ChipAuthenticationPublicKeyInfo)? {
        var candidates: [(ChipAuthenticationInfo, ChipAuthenticationPublicKeyInfo)] = []

        for info in dg14.chipAuthInfos {
            if let keyId = info.keyId {
                if let matching = dg14.chipAuthPublicKeys.first(where: { $0.agreement == info.agreement && $0.keyId == keyId }) {
                    candidates.append((info, matching))
                }
            } else if let matching = dg14.chipAuthPublicKeys.first(where: { $0.agreement == info.agreement }) {
                candidates.append((info, matching))
            }
        }

        return candidates
            .filter { pair in
                if pair.1.agreement == .ecdh {
                    guard let cid = pair.1.curveId else { return false }
                    return PassportCrypto.ecFieldBytes(curveId: cid) > 0
                }
                return false // DH CA requires explicit DG14 group params (p,g,q) when non-MODP
            }
            .sorted { lhs, rhs in
                lhs.0.cipher.preferenceScore > rhs.0.cipher.preferenceScore
            }
            .first
    }

    /// Derives Chip Authentication SM session keys and `ID_PICC` from an ECDH shared secret and PCD ephemeral key.
    public static func buildECDHChannel(
        cipher: SecureMessagingCipher,
        sharedSecret: [UInt8],
        pcdEphemeralPubUncompressed: [UInt8],
        curveFieldBytes: Int
    ) -> (channel: SecureMessagingChannel, idPICC: [UInt8]) {
        let kEnc = PassportCrypto.deriveKDFKey(
            seed: sharedSecret,
            counter: 1,
            useSHA256: cipher.usesSHA256,
            keyLength: cipher.keyLength,
            applyDESParity: cipher == .tripleDES
        )
        let kMac = PassportCrypto.deriveKDFKey(
            seed: sharedSecret,
            counter: 2,
            useSHA256: cipher.usesSHA256,
            keyLength: cipher.keyLength,
            applyDESParity: cipher == .tripleDES
        )
        let initialSSC = [UInt8](repeating: 0, count: cipher.blockSize)
        // Per BSI TR-03110 Part 1 §4.4: for ECDH, ID_PICC = compressed key = x(PK_PCD)
        let idPICC: [UInt8]
        if pcdEphemeralPubUncompressed.count >= 1 + curveFieldBytes {
            idPICC = Array(pcdEphemeralPubUncompressed[1..<(1 + curveFieldBytes)])
        } else {
            idPICC = pcdEphemeralPubUncompressed
        }
        return (SecureMessagingChannel(cipher: cipher, kEnc: kEnc, kMac: kMac, ssc: initialSSC), idPICC)
    }

    public static func perform(
        dg14: DG14SecurityInfos,
        sendAPDU: @escaping (APDUCommand, @escaping (APDUResponse, Error?) -> Void) -> Void,
        completion: @escaping (Result<ChipAuthSession, ChipAuthResult>) -> Void
    ) {
        guard let (info, pubKey) = selectBestPair(from: dg14),
              let curveId = pubKey.curveId else {
            completion(.failure(.notSupported))
            return
        }

        let fieldBytes = PassportCrypto.ecFieldBytes(curveId: curveId)
        guard let eph = PassportCrypto.ecdhGenerateKeypair(curveId: curveId) else {
            completion(.failure(ChipAuthResult(status: .failed("Failed to generate CA ephemeral keypair."))))
            return
        }

        // MSE:Set KAT (CLA=00, INS=22, P1=41, P2=A6): 0x91 <PK_PCD> [0x84 <keyId>]
        var mseData = ASN1Parser.encodeTLV(tag: [0x91], value: eph.pubUncompressed)
        if let keyId = pubKey.keyId ?? info.keyId {
            mseData.append(contentsOf: ASN1Parser.encodeTLV(tag: [0x84], value: [UInt8(keyId & 0xFF)]))
        }
        let mseCmd = APDUCommand(cla: 0x00, ins: 0x22, p1: 0x41, p2: 0xA6, data: mseData)

        sendAPDU(mseCmd) { response, error in
            guard error == nil, response.isSuccess else {
                completion(.failure(ChipAuthResult(status: .failed(String(format: "CA MSE:Set KAT failed (SW=%04X).", response.sw)))))
                return
            }

            guard let sharedSecret = PassportCrypto.paceECDHComputeSecret(
                curveId: curveId,
                skEph: eph.priv,
                pkPICCEph: pubKey.publicKeyBytes
            ) else {
                completion(.failure(ChipAuthResult(status: .failed("CA ECDH shared secret computation failed."))))
                return
            }

            let built = buildECDHChannel(
                cipher: info.cipher,
                sharedSecret: sharedSecret,
                pcdEphemeralPubUncompressed: eph.pubUncompressed,
                curveFieldBytes: fieldBytes
            )
            let proto = "CA-ECDH-\(info.cipher.rawValue)"
            let res = ChipAuthResult(status: .passed, protocolName: proto, details: "Established fresh Chip Authentication secure channel.")
            completion(.success(ChipAuthSession(channel: built.channel, idPICC: built.idPICC, result: res)))
        }
    }
}
