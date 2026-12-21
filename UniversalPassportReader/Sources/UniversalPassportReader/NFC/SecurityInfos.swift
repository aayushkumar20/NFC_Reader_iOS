import Foundation

public enum PACEMappingType: String {
    case genericMapping = "GM"
    case integratedMapping = "IM"
    case cam = "CAM"
}

public enum PACEKeyAgreement: String {
    case ecdh = "ECDH"
    case dh = "DH"
}

public enum SecureMessagingCipher: String {
    case tripleDES = "3DES-CBC-CBC"
    case aes128 = "AES-128-CBC-CMAC"
    case aes192 = "AES-192-CBC-CMAC"
    case aes256 = "AES-256-CBC-CMAC"

    public var blockSize: Int {
        return self == .tripleDES ? 8 : 16
    }

    public var keyLength: Int {
        switch self {
        case .tripleDES, .aes128: return 16
        case .aes192: return 24
        case .aes256: return 32
        }
    }

    public var usesSHA256: Bool {
        switch self {
        case .tripleDES, .aes128: return false
        case .aes192, .aes256: return true
        }
    }

    public var preferenceScore: Int {
        switch self {
        case .aes256: return 4
        case .aes192: return 3
        case .aes128: return 2
        case .tripleDES: return 1
        }
    }
}

public struct PACEInfo: Equatable {
    public let oid: String
    public let version: Int
    public let parameterId: Int?
    public let agreement: PACEKeyAgreement
    public let mapping: PACEMappingType
    public let cipher: SecureMessagingCipher

    public var isSupported: Bool {
        guard mapping == .genericMapping, let paramId = parameterId else { return false }
        switch agreement {
        case .ecdh:
            return PassportCrypto.ecFieldBytes(curveId: paramId) > 0
        case .dh:
            return paramId == 1 || paramId == 2
        }
    }

    public static func fromOID(_ oid: String, version: Int, parameterId: Int?) -> PACEInfo? {
        // ICAO 9303 / BSI TR-03110 PACE OID prefix: 0.4.0.127.0.7.2.2.4.<agreement+mapping>.<cipher>
        let prefix = "0.4.0.127.0.7.2.2.4."
        guard oid.hasPrefix(prefix) else { return nil }
        let suffix = oid.dropFirst(prefix.count).split(separator: ".").compactMap { Int($0) }
        guard suffix.count == 2 else { return nil }

        let agreement: PACEKeyAgreement
        let mapping: PACEMappingType
        switch suffix[0] {
        case 1: agreement = .dh; mapping = .genericMapping
        case 2: agreement = .ecdh; mapping = .genericMapping
        case 3: agreement = .dh; mapping = .integratedMapping
        case 4: agreement = .ecdh; mapping = .integratedMapping
        case 6: agreement = .ecdh; mapping = .cam
        default: return nil
        }

        let cipher: SecureMessagingCipher
        switch suffix[1] {
        case 1: cipher = .tripleDES
        case 2: cipher = .aes128
        case 3: cipher = .aes192
        case 4: cipher = .aes256
        default: return nil
        }

        return PACEInfo(
            oid: oid,
            version: version,
            parameterId: parameterId,
            agreement: agreement,
            mapping: mapping,
            cipher: cipher
        )
    }
}

public struct EFCOMInfo {
    public let ldsVersion: String?
    public let unicodeVersion: String?
    public let dataGroupTags: [UInt8] // e.g., 0x61 (DG1), 0x75 (DG2), 0x6B (DG11), 0x6C (DG12), 0x6E (DG14), 0x6F (DG15)

    public func hasDataGroup(_ tag: UInt8) -> Bool {
        return dataGroupTags.contains(tag)
    }
}

public enum SecurityInfosParser {

    public static func parsePACEInfos(from cardAccessBytes: [UInt8]) -> [PACEInfo] {
        let topNodes = ASN1Parser.parse(bytes: cardAccessBytes)
        // EF.CardAccess is a SET (0x31) of SEQUENCE (0x30) SecurityInfo entries
        guard let setNode = topNodes.first(where: { $0.tagValue == 0x31 }) else {
            return []
        }

        var result: [PACEInfo] = []
        for entry in setNode.children where entry.tagValue == 0x30 {
            let fields = entry.children
            guard fields.count >= 2,
                  fields[0].tagValue == 0x06,
                  let oid = ASN1Parser.decodeOID(fields[0].value),
                  fields[1].tagValue == 0x02,
                  let version = decodeSmallInt(fields[1].value) else {
                continue
            }

            var paramId: Int? = nil
            if fields.count >= 3 && fields[2].tagValue == 0x02 {
                paramId = decodeSmallInt(fields[2].value)
            }

            if let info = PACEInfo.fromOID(oid, version: version, parameterId: paramId) {
                result.append(info)
            }
        }
        return result
    }

    public static func selectBestPACEInfo(from infos: [PACEInfo]) -> PACEInfo? {
        return infos
            .filter { $0.isSupported }
            .sorted { lhs, rhs in
                if lhs.agreement != rhs.agreement {
                    return lhs.agreement == .ecdh
                }
                if lhs.cipher.preferenceScore != rhs.cipher.preferenceScore {
                    return lhs.cipher.preferenceScore > rhs.cipher.preferenceScore
                }
                return lhs.version > rhs.version
            }
            .first
    }

    public static func parseEFCOM(from comBytes: [UInt8]) -> EFCOMInfo? {
        let nodes = ASN1Parser.parse(bytes: comBytes)
        guard let root = nodes.first(where: { $0.tagValue == 0x60 }) else { return nil }
        let lds = ASN1Parser.findNode(tag: 0x5F01, in: [root]).flatMap { String(bytes: $0.value, encoding: .ascii) }
        let uni = ASN1Parser.findNode(tag: 0x5F36, in: [root]).flatMap { String(bytes: $0.value, encoding: .ascii) }
        let tags = ASN1Parser.findNode(tag: 0x5C, in: [root])?.value ?? []
        return EFCOMInfo(ldsVersion: lds, unicodeVersion: uni, dataGroupTags: tags)
    }

    private static func decodeSmallInt(_ bytes: [UInt8]) -> Int? {
        guard !bytes.isEmpty && bytes.count <= 4 else { return nil }
        var value = 0
        for b in bytes {
            value = (value << 8) | Int(b)
        }
        return value
    }
}
