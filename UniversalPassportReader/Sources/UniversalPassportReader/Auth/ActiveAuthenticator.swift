import Foundation

public enum ActiveAuthStatus: Equatable {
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

public struct ActiveAuthResult: Equatable {
    public let status: ActiveAuthStatus
    public let algorithm: String?
    public let details: String

    public init(status: ActiveAuthStatus, algorithm: String? = nil, details: String = "") {
        self.status = status
        self.algorithm = algorithm
        self.details = details
    }

    public static let notPerformed = ActiveAuthResult(status: .notPerformed, details: "Active Authentication was not run.")
    public static let notSupported = ActiveAuthResult(status: .notSupported, details: "Chip does not expose EF.DG15 Active Authentication.")
}

public enum ActiveAuthenticator {

    public enum DG15PublicKey {
        case rsa(modulus: [UInt8], exponent: [UInt8])
        case ecdsa(curveId: Int, pubUncompressed: [UInt8])
    }

    /// Parses EF.DG15 (Tag 0x6F -> SubjectPublicKeyInfo).
    public static func parseDG15(_ dg15Bytes: [UInt8]) -> DG15PublicKey? {
        let top = ASN1Parser.parse(bytes: dg15Bytes)
        let spkiContainer: [TLVNode]
        if let dg15Root = top.first(where: { $0.tagValue == 0x6F }) {
            spkiContainer = dg15Root.children
        } else {
            spkiContainer = top
        }

        guard let spki = spkiContainer.first(where: { $0.tagValue == 0x30 }),
              spki.children.count >= 2 else {
            return nil
        }

        let algSeq = spki.children[0]
        let bitStr = spki.children[1]
        guard algSeq.tagValue == 0x30,
              bitStr.tagValue == 0x03,
              bitStr.value.count >= 2,
              let algOIDNode = algSeq.children.first(where: { $0.tagValue == 0x06 }),
              let algOID = ASN1Parser.decodeOID(algOIDNode.value) else {
            return nil
        }

        let keyBytes = Array(bitStr.value.dropFirst())
        if algOID == "1.2.840.113549.1.1.1" { // RSA
            let rsaNodes = ASN1Parser.parse(bytes: keyBytes)
            guard let rsaSeq = rsaNodes.first(where: { $0.tagValue == 0x30 }),
                  rsaSeq.children.count >= 2,
                  rsaSeq.children[0].tagValue == 0x02,
                  rsaSeq.children[1].tagValue == 0x02 else {
                return nil
            }
            return .rsa(
                modulus: stripLeadingZero(rsaSeq.children[0].value),
                exponent: stripLeadingZero(rsaSeq.children[1].value)
            )
        } else if algOID == "1.2.840.10045.2.1" { // EC
            guard let curveId = resolveCurveId(fromAlgSeq: algSeq) else {
                return nil
            }
            return .ecdsa(curveId: curveId, pubUncompressed: keyBytes)
        }
        return nil
    }

    /// Verifies an Active Authentication signature over the 8-byte challenge `rndIFD`.
    public static func verify(
        dg15Key: DG15PublicKey,
        challenge rndIFD: [UInt8],
        signature: [UInt8]
    ) -> ActiveAuthResult {
        switch dg15Key {
        case .rsa(let modulus, let exponent):
            guard let recovered = PassportCrypto.modPow(base: signature, exponent: exponent, modulus: modulus) else {
                return ActiveAuthResult(status: .failed("RSA modular exponentiation failed."), algorithm: "RSA")
            }
            if verifyISO9796_2(recovered: recovered, challenge: rndIFD) {
                return ActiveAuthResult(status: .passed, algorithm: "RSA-ISO9796-2", details: "Chip proved possession of DG15 RSA private key.")
            }
            return ActiveAuthResult(status: .failed("ISO 9796-2 signature recovery failed."), algorithm: "RSA-ISO9796-2")

        case .ecdsa(let curveId, let pubUncompressed):
            let fieldBytes = PassportCrypto.ecFieldBytes(curveId: curveId)
            guard fieldBytes > 0 else {
                return ActiveAuthResult(status: .failed("Unsupported EC curve ID \(curveId)."), algorithm: "ECDSA")
            }

            // ICAO 9303 ECDSA Active Authentication sends plain r || s (or rarely DER)
            let sigR: [UInt8]
            let sigS: [UInt8]
            if signature.count == 2 * fieldBytes {
                sigR = Array(signature[0..<fieldBytes])
                sigS = Array(signature[fieldBytes..<(2 * fieldBytes)])
            } else if let der = PassiveAuthenticator.parseDERECDSASignature(signature) {
                sigR = der.r
                sigS = der.s
            } else {
                return ActiveAuthResult(status: .failed("Unexpected ECDSA signature length (\(signature.count))."), algorithm: "ECDSA")
            }

            // Try matching hash algorithms (chips use SHA-1/256/384/512 depending on curve & generation)
            let hashes: [(String, [UInt8])] = [
                ("SHA-256", PassportCrypto.sha256(rndIFD)),
                ("SHA-1", PassportCrypto.sha1(rndIFD)),
                ("SHA-384", PassportCrypto.sha384(rndIFD)),
                ("SHA-512", PassportCrypto.sha512(rndIFD))
            ]
            for (name, digest) in hashes {
                if PassportCrypto.ecdsaVerifyDigest(
                    curveId: curveId,
                    pubUncompressed: pubUncompressed,
                    digest: digest,
                    sigR: sigR,
                    sigS: sigS
                ) {
                    return ActiveAuthResult(status: .passed, algorithm: "ECDSA-\(name)", details: "Chip proved possession of DG15 EC private key.")
                }
            }
            return ActiveAuthResult(status: .failed("ECDSA signature verification failed."), algorithm: "ECDSA")
        }
    }

    /// ISO/IEC 9796-2 Scheme 1 verification: 0x6A || M1 || H(M1 || RND.IFD) || trailer
    public static func verifyISO9796_2(recovered: [UInt8], challenge: [UInt8]) -> Bool {
        guard recovered.count >= 22, recovered[0] == 0x6A else { return false }

        let hashFunc: ([UInt8]) -> [UInt8]
        let hashLen: Int
        let trailerLen: Int

        if recovered.last == 0xBC {
            hashFunc = PassportCrypto.sha1
            hashLen = 20
            trailerLen = 1
        } else if recovered.count >= 2 && recovered.last == 0xCC {
            let hashID = recovered[recovered.count - 2]
            trailerLen = 2
            switch hashID {
            case 0x33: hashFunc = PassportCrypto.sha1; hashLen = 20
            case 0x34: hashFunc = PassportCrypto.sha256; hashLen = 32
            case 0x35: hashFunc = PassportCrypto.sha512; hashLen = 64
            case 0x36: hashFunc = PassportCrypto.sha384; hashLen = 48
            default: return false
            }
        } else {
            return false
        }

        let hashStart = recovered.count - trailerLen - hashLen
        guard hashStart >= 1 else { return false }
        let m1 = Array(recovered[1..<hashStart])
        let embeddedHash = Array(recovered[hashStart..<(hashStart + hashLen)])
        let computedHash = hashFunc(m1 + challenge)
        return embeddedHash == computedHash
    }

    public static func resolveCurveId(fromAlgSeq algSeq: TLVNode) -> Int? {
        guard algSeq.children.count >= 2 else { return nil }
        let param = algSeq.children[1]
        if param.tagValue == 0x06, let oid = ASN1Parser.decodeOID(param.value) {
            return curveId(forOID: oid)
        }
        // Explicit ECParameters SEQUENCE { version, fieldID, curve, base, order, ... }
        if param.tagValue == 0x30 && param.children.count >= 5 {
            let fieldID = param.children[1]
            let order = param.children[4]
            if fieldID.tagValue == 0x30 && fieldID.children.count >= 2 && order.tagValue == 0x02 {
                let prime = stripLeadingZero(fieldID.children[1].value)
                let n = stripLeadingZero(order.value)
                return PassportCrypto.matchCurveId(p: prime, n: n)
            }
        }
        return nil
    }

    public static func curveId(forOID oid: String) -> Int? {
        switch oid {
        case "1.2.840.10045.3.1.7":    return 12 // NIST P-256
        case "1.3.36.3.3.2.8.1.1.7":   return 13 // brainpoolP256r1
        case "1.3.132.0.34":           return 15 // NIST P-384
        case "1.3.36.3.3.2.8.1.1.9":   return 16 // brainpoolP320r1
        case "1.3.36.3.3.2.8.1.1.11":  return 17 // brainpoolP384r1
        case "1.3.132.0.35":           return 18 // NIST P-521
        case "1.3.36.3.3.2.8.1.1.13":  return 19 // brainpoolP512r1
        default: return nil
        }
    }

    private static func stripLeadingZero(_ bytes: [UInt8]) -> [UInt8] {
        var b = bytes
        while b.count > 1 && b[0] == 0x00 {
            b.removeFirst()
        }
        return b
    }
}
