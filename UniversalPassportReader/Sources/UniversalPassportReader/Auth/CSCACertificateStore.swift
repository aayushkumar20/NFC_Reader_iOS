import Foundation
import Security

public enum CertificateChainResult: Equatable {
    case trusted(anchorSubject: String, isDocumentSignerExpired: Bool)
    case untrusted(reason: String)
}

/// Manages Country Signing Certificate Authority (CSCA) root certificates
/// used for ICAO Doc 9303 Passive Authentication.
/// Supports DER/PEM X.509 certificates, ICAO Master Lists (CMS 2.23.136.1.1.2), and LDIF dumps.
public final class CSCACertificateStore {
    public static let shared = CSCACertificateStore()

    private let lock = NSLock()
    private var certificates: [SecCertificate] = []

    public init() {}

    public var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return certificates.count
    }

    public var allCertificates: [SecCertificate] {
        lock.lock()
        defer { lock.unlock() }
        return certificates
    }

    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        certificates.removeAll()
    }

    @discardableResult
    public func addCertificate(_ cert: SecCertificate) -> Bool {
        let der = SecCertificateCopyData(cert) as Data
        lock.lock()
        defer { lock.unlock() }
        let alreadyExists = certificates.contains { (SecCertificateCopyData($0) as Data) == der }
        if !alreadyExists {
            certificates.append(cert)
        }
        return !alreadyExists
    }

    @discardableResult
    public func addCertificate(derData: Data) -> Bool {
        guard let cert = SecCertificateCreateWithData(nil, derData as CFData) else {
            return false
        }
        return addCertificate(cert)
    }

    @discardableResult
    public func addCertificates(pemString: String) -> Int {
        let beginMarker = "-----BEGIN CERTIFICATE-----"
        let endMarker = "-----END CERTIFICATE-----"
        var added = 0
        var searchRange = pemString.startIndex..<pemString.endIndex

        while let beginRange = pemString.range(of: beginMarker, range: searchRange),
              let endRange = pemString.range(of: endMarker, range: beginRange.upperBound..<pemString.endIndex) {
            let base64Body = String(pemString[beginRange.upperBound..<endRange.lowerBound])
                .components(separatedBy: .whitespacesAndNewlines)
                .joined()
            if let der = Data(base64Encoded: base64Body), addCertificate(derData: der) {
                added += 1
            }
            searchRange = endRange.upperBound..<pemString.endIndex
        }
        return added
    }

    /// Loads an ICAO Doc 9303 CSCA Master List (CMS ContentInfo with eContentType 2.23.136.1.1.2).
    @discardableResult
    public func loadMasterList(cmsData: Data) -> Int {
        let bytes = [UInt8](cmsData)
        let top = ASN1Parser.parse(bytes: bytes)
        guard let contentInfo = top.first(where: { $0.tagValue == 0x30 }),
              let explicit0 = ASN1Parser.findDirectChild(tag: 0xA0, in: contentInfo),
              let signedData = explicit0.children.first(where: { $0.tagValue == 0x30 }),
              let encapContentInfo = signedData.children.dropFirst(2).first(where: { $0.tagValue == 0x30 }) else {
            return 0
        }

        // Verify eContentType is id-icao-cscaMasterList (2.23.136.1.1.2)
        if let eTypeNode = encapContentInfo.children.first(where: { $0.tagValue == 0x06 }),
           let oid = ASN1Parser.decodeOID(eTypeNode.value),
           oid != "2.23.136.1.1.2" {
            // Still allow if wrapped generic cert list
        }

        guard let eContentExplicit = ASN1Parser.findDirectChild(tag: 0xA0, in: encapContentInfo),
              let eContentOctet = ASN1Parser.findDirectChild(tag: 0x04, in: eContentExplicit) else {
            return 0
        }

        let mlNodes = ASN1Parser.parse(bytes: eContentOctet.value)
        guard let mlSeq = mlNodes.first(where: { $0.tagValue == 0x30 }),
              let certSet = mlSeq.children.first(where: { $0.tagValue == 0x31 }) else {
            return 0
        }

        var added = 0
        for certNode in certSet.children where certNode.tagValue == 0x30 {
            if addCertificate(derData: Data(certNode.rawBytes)) {
                added += 1
            }
        }
        return added
    }

    /// Loads certificates from an ICAO PKD LDIF file (`cACertificate;binary::` / `userCertificate;binary::`).
    @discardableResult
    public func loadLDIF(ldifData: Data) -> Int {
        guard let text = String(data: ldifData, encoding: .utf8) ?? String(data: ldifData, encoding: .ascii) else {
            return 0
        }
        // Unfold RFC 2849 continuation lines (lines starting with a single space)
        var unfolded: [String] = []
        for rawLine in text.components(separatedBy: .newlines) {
            if rawLine.hasPrefix(" ") && !unfolded.isEmpty {
                unfolded[unfolded.count - 1].append(String(rawLine.dropFirst()))
            } else {
                unfolded.append(rawLine)
            }
        }

        var added = 0
        let prefixes = ["cacertificate;binary::", "cacertificate::", "pkdmasterlistcontent::"]
        for line in unfolded {
            let lower = line.lowercased()
            for prefix in prefixes {
                if lower.hasPrefix(prefix) {
                    let b64 = String(line.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                    guard let data = Data(base64Encoded: b64) else { continue }
                    if prefix.contains("masterlist") {
                        added += loadMasterList(cmsData: data)
                    } else if addCertificate(derData: data) {
                        added += 1
                    }
                    break
                }
            }
        }
        return added
    }

    /// Auto-loads any CSCA certificates or Master Lists bundled in the provided bundle.
    @discardableResult
    public func loadFromBundle(_ bundle: Bundle = .main) -> Int {
        var added = 0
        let extensions = ["ml", "mls", "der", "cer", "crt", "pem", "ldif"]
        for ext in extensions {
            guard let urls = bundle.urls(forResourcesWithExtension: ext, subdirectory: nil) else { continue }
            for url in urls {
                guard let data = try? Data(contentsOf: url) else { continue }
                switch ext {
                case "ml", "mls":
                    added += loadMasterList(cmsData: data)
                case "pem":
                    if let pem = String(data: data, encoding: .utf8) {
                        added += addCertificates(pemString: pem)
                    }
                case "ldif":
                    added += loadLDIF(ldifData: data)
                default:
                    if addCertificate(derData: data) {
                        added += 1
                    }
                }
            }
        }
        return added
    }

    /// Verifies a Document Signer certificate against loaded CSCA anchors.
    public func verifyDocumentSignerCertificate(
        _ dsCert: SecCertificate,
        referenceDate: Date = Date()
    ) -> CertificateChainResult {
        let anchors = allCertificates
        guard !anchors.isEmpty else {
            return .untrusted(reason: "No CSCA certificates loaded in trust store.")
        }

        let policy = SecPolicyCreateBasicX509()
        var trustOpt: SecTrust?
        let status = SecTrustCreateWithCertificates(dsCert, policy, &trustOpt)
        guard status == errSecSuccess, let trust = trustOpt else {
            return .untrusted(reason: "Failed to initialize X.509 trust evaluation.")
        }

        SecTrustSetAnchorCertificates(trust, anchors as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        SecTrustSetVerifyDate(trust, referenceDate as CFDate)

        var error: CFError?
        if SecTrustEvaluateWithError(trust, &error) {
            let anchorName = (SecCertificateCopySubjectSummary(anchors[0]) as String?) ?? "CSCA"
            let expired = isCertificateExpired(dsCert, at: referenceDate)
            return .trusted(anchorSubject: anchorName, isDocumentSignerExpired: expired)
        }

        // Direct cryptographic signature fallback for CSCAs with non-standard X.509 extensions
        let dsDER = [UInt8](SecCertificateCopyData(dsCert) as Data)
        guard let (tbsBytes, sigAlgOID, sigBytes) = extractCertTBSSignature(derBytes: dsDER) else {
            return .untrusted(reason: error?.localizedDescription ?? "Certificate chain evaluation failed.")
        }

        for anchor in anchors {
            guard let anchorKey = SecCertificateCopyKey(anchor) else { continue }
            if let secAlg = mapSignatureAlgorithm(oid: sigAlgOID) {
                var verifyErr: Unmanaged<CFError>?
                let ok = SecKeyVerifySignature(
                    anchorKey,
                    secAlg,
                    Data(tbsBytes) as CFData,
                    Data(sigBytes) as CFData,
                    &verifyErr
                )
                if ok {
                    let anchorName = (SecCertificateCopySubjectSummary(anchor) as String?) ?? "CSCA"
                    let expired = isCertificateExpired(dsCert, at: referenceDate)
                    return .trusted(anchorSubject: anchorName, isDocumentSignerExpired: expired)
                }
            }
        }

        return .untrusted(reason: error?.localizedDescription ?? "Document Signer certificate not signed by any loaded CSCA.")
    }

    private func isCertificateExpired(_ cert: SecCertificate, at date: Date) -> Bool {
        let der = [UInt8](SecCertificateCopyData(cert) as Data)
        let top = ASN1Parser.parse(bytes: der)
        guard let certSeq = top.first(where: { $0.tagValue == 0x30 }),
              let tbs = certSeq.children.first(where: { $0.tagValue == 0x30 }) else {
            return false
        }
        // validity is the SEQUENCE after version(opt), serial, signature, issuer
        let seqChildren = tbs.children
        let offset = seqChildren.first?.tagValue == 0xA0 ? 1 : 0
        guard seqChildren.count > offset + 3 else { return false }
        let validity = seqChildren[offset + 3]
        guard validity.tagValue == 0x30, validity.children.count >= 2 else { return false }
        if let notAfter = parseASN1Date(validity.children[1]) {
            return date > notAfter
        }
        return false
    }

    private func parseASN1Date(_ node: TLVNode) -> Date? {
        guard let str = String(bytes: node.value, encoding: .ascii) else { return nil }
        let formatter = DateFormatter()
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        if node.tagValue == 0x17 { // UTCTime YYMMDDHHMMSSZ
            formatter.dateFormat = "yyMMddHHmmss'Z'"
        } else if node.tagValue == 0x18 { // GeneralizedTime YYYYMMDDHHMMSSZ
            formatter.dateFormat = "yyyyMMddHHmmss'Z'"
        } else {
            return nil
        }
        return formatter.date(from: str)
    }

    private func extractCertTBSSignature(derBytes: [UInt8]) -> (tbs: [UInt8], algOID: String, sig: [UInt8])? {
        let top = ASN1Parser.parse(bytes: derBytes)
        guard let certSeq = top.first(where: { $0.tagValue == 0x30 }),
              certSeq.children.count >= 3 else {
            return nil
        }
        let tbsNode = certSeq.children[0]
        let algNode = certSeq.children[1]
        let sigBitStr = certSeq.children[2]
        guard tbsNode.tagValue == 0x30,
              algNode.tagValue == 0x30,
              let oidNode = algNode.children.first(where: { $0.tagValue == 0x06 }),
              let oid = ASN1Parser.decodeOID(oidNode.value),
              sigBitStr.tagValue == 0x03,
              sigBitStr.value.count >= 2 else {
            return nil
        }
        // Strip leading unused-bits byte from BIT STRING
        let sigBytes = Array(sigBitStr.value.dropFirst())
        return (tbsNode.rawBytes, oid, sigBytes)
    }

    private func mapSignatureAlgorithm(oid: String) -> SecKeyAlgorithm? {
        switch oid {
        case "1.2.840.113549.1.1.5":  return .rsaSignatureMessagePKCS1v15SHA1
        case "1.2.840.113549.1.1.14": return .rsaSignatureMessagePKCS1v15SHA224
        case "1.2.840.113549.1.1.11": return .rsaSignatureMessagePKCS1v15SHA256
        case "1.2.840.113549.1.1.12": return .rsaSignatureMessagePKCS1v15SHA384
        case "1.2.840.113549.1.1.13": return .rsaSignatureMessagePKCS1v15SHA512
        case "1.2.840.10045.4.1":    return .ecdsaSignatureMessageX962SHA1
        case "1.2.840.10045.4.3.1":  return .ecdsaSignatureMessageX962SHA224
        case "1.2.840.10045.4.3.2":  return .ecdsaSignatureMessageX962SHA256
        case "1.2.840.10045.4.3.3":  return .ecdsaSignatureMessageX962SHA384
        case "1.2.840.10045.4.3.4":  return .ecdsaSignatureMessageX962SHA512
        default: return nil
        }
    }
}
