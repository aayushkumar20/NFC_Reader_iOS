import Foundation
import Security

public enum PassiveAuthStatus: Equatable {
    case verified
    case hashesAndSignatureValidNoCSCA
    case failed(String)
    case notPerformed

    public var isVerified: Bool {
        if case .verified = self { return true }
        return false
    }

    public var displayText: String {
        switch self {
        case .verified: return "VERIFIED"
        case .hashesAndSignatureValidNoCSCA: return "NO CSCA"
        case .failed: return "FAILED"
        case .notPerformed: return "NOT RUN"
        }
    }
}

public struct PassiveAuthResult: Equatable {
    public let status: PassiveAuthStatus
    public let dataGroupHashResults: [Int: Bool]
    public let digestAlgorithm: String?
    public let signatureAlgorithm: String?
    public let documentSignerSubject: String?
    public let trustedCSCASubject: String?
    public let isDocumentSignerExpired: Bool
    public let isSignatureValid: Bool
    public let details: String

    public init(
        status: PassiveAuthStatus,
        dataGroupHashResults: [Int: Bool] = [:],
        digestAlgorithm: String? = nil,
        signatureAlgorithm: String? = nil,
        documentSignerSubject: String? = nil,
        trustedCSCASubject: String? = nil,
        isDocumentSignerExpired: Bool = false,
        isSignatureValid: Bool = false,
        details: String = ""
    ) {
        self.status = status
        self.dataGroupHashResults = dataGroupHashResults
        self.digestAlgorithm = digestAlgorithm
        self.signatureAlgorithm = signatureAlgorithm
        self.documentSignerSubject = documentSignerSubject
        self.trustedCSCASubject = trustedCSCASubject
        self.isDocumentSignerExpired = isDocumentSignerExpired
        self.isSignatureValid = isSignatureValid
        self.details = details
    }

    public static let notPerformed = PassiveAuthResult(
        status: .notPerformed,
        details: "Passive Authentication was not executed."
    )
}

public enum PassiveAuthenticator {

    /// Performs ICAO Doc 9303 Part 11 Passive Authentication:
    /// 1. Parses EF.SOD (Tag 0x77 -> CMS SignedData -> LDSSecurityObject)
    /// 2. Verifies hash of every supplied Data Group matches LDSSecurityObject
    /// 3. Verifies Document Signer signature over signedAttrs / LDSSecurityObject
    /// 4. Validates Document Signer certificate against the CSCA trust store
    public static func verify(
        sodBytes: [UInt8],
        dataGroups: [Int: [UInt8]],
        trustStore: CSCACertificateStore = .shared,
        referenceDate: Date = Date()
    ) -> PassiveAuthResult {
        // 1. Unwrap EF.SOD tag 0x77 if present
        let topNodes = ASN1Parser.parse(bytes: sodBytes)
        let contentInfoContainer: [TLVNode]
        if let sodRoot = topNodes.first(where: { $0.tagValue == 0x77 }) {
            contentInfoContainer = sodRoot.children
        } else {
            contentInfoContainer = topNodes
        }

        guard let contentInfo = contentInfoContainer.first(where: { $0.tagValue == 0x30 }),
              let explicitContent = ASN1Parser.findDirectChild(tag: 0xA0, in: contentInfo),
              let signedData = explicitContent.children.first(where: { $0.tagValue == 0x30 }) else {
            return PassiveAuthResult(status: .failed("Invalid EF.SOD CMS SignedData structure."), details: "Could not parse ContentInfo/SignedData.")
        }

        let sdFields = signedData.children
        // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, certificates [0] IMPLICIT, crls [1] IMPLICIT, signerInfos }
        guard sdFields.count >= 4,
              let encapContentInfo = sdFields.dropFirst(2).first(where: { $0.tagValue == 0x30 }),
              let eContentExplicit = ASN1Parser.findDirectChild(tag: 0xA0, in: encapContentInfo),
              let eContentOctet = ASN1Parser.findDirectChild(tag: 0x04, in: eContentExplicit) else {
            return PassiveAuthResult(status: .failed("Missing LDSSecurityObject inside EF.SOD."), details: "encapContentInfo missing eContent.")
        }

        let ldsBytes = eContentOctet.value
        let ldsNodes = ASN1Parser.parse(bytes: ldsBytes)
        guard let ldsSeq = ldsNodes.first(where: { $0.tagValue == 0x30 }),
              ldsSeq.children.count >= 3 else {
            return PassiveAuthResult(status: .failed("Malformed LDSSecurityObject."), details: "Expected version, hashAlgorithm, dataGroupHashValues.")
        }

        // Parse hash algorithm from LDSSecurityObject
        let hashAlgSeq = ldsSeq.children[1]
        guard hashAlgSeq.tagValue == 0x30,
              let hashOIDNode = hashAlgSeq.children.first(where: { $0.tagValue == 0x06 }),
              let hashAlgOID = ASN1Parser.decodeOID(hashOIDNode.value),
              let dgHashFunc = digestFunction(for: hashAlgOID) else {
            return PassiveAuthResult(status: .failed("Unsupported digest algorithm in EF.SOD."), details: "Unknown hash OID.")
        }

        // Parse expected data group hashes
        guard let dgHashesSeq = ldsSeq.children.dropFirst(2).first(where: { $0.tagValue == 0x30 }) else {
            return PassiveAuthResult(status: .failed("Missing dataGroupHashValues in EF.SOD."), details: "Malformed sequence.")
        }

        var expectedHashes: [Int: [UInt8]] = [:]
        for entry in dgHashesSeq.children where entry.tagValue == 0x30 && entry.children.count >= 2 {
            let numNode = entry.children[0]
            let hashNode = entry.children[1]
            if numNode.tagValue == 0x02, hashNode.tagValue == 0x04,
               let num = decodeSmallInt(numNode.value) {
                expectedHashes[num] = hashNode.value
            }
        }

        // 2. Verify Data Group hashes
        var dgResults: [Int: Bool] = [:]
        var allHashesValid = true
        for (dgNum, dgData) in dataGroups {
            guard let expected = expectedHashes[dgNum] else {
                dgResults[dgNum] = false
                allHashesValid = false
                continue
            }
            let actual = dgHashFunc(dgData)
            let match = (actual == expected)
            dgResults[dgNum] = match
            if !match { allHashesValid = false }
        }

        guard !dgResults.isEmpty else {
            return PassiveAuthResult(
                status: .failed("No data groups provided for hash verification."),
                digestAlgorithm: digestName(for: hashAlgOID),
                details: "Missing DG bytes."
            )
        }

        guard allHashesValid else {
            let failedDGs = dgResults.filter { !$0.value }.keys.sorted().map { "DG\($0)" }.joined(separator: ", ")
            return PassiveAuthResult(
                status: .failed("Hash mismatch for \(failedDGs)."),
                dataGroupHashResults: dgResults,
                digestAlgorithm: digestName(for: hashAlgOID),
                details: "Data group tampering detected: \(failedDGs) hash mismatch."
            )
        }

        // 3. Extract Document Signer Certificate(s)
        guard let certsNode = sdFields.first(where: { $0.tagValue == 0xA0 }) else {
            return PassiveAuthResult(
                status: .failed("EF.SOD contains no Document Signer certificate."),
                dataGroupHashResults: dgResults,
                digestAlgorithm: digestName(for: hashAlgOID),
                details: "SignedData.certificates missing."
            )
        }

        let dsCerts: [SecCertificate] = certsNode.children.compactMap { node in
            guard node.tagValue == 0x30 else { return nil }
            return SecCertificateCreateWithData(nil, Data(node.rawBytes) as CFData)
        }
        guard let dsCert = dsCerts.first else {
            return PassiveAuthResult(
                status: .failed("Unable to decode Document Signer X.509 certificate."),
                dataGroupHashResults: dgResults,
                digestAlgorithm: digestName(for: hashAlgOID),
                details: "Certificate parsing failed."
            )
        }
        let dsSubject = (SecCertificateCopySubjectSummary(dsCert) as String?) ?? "Document Signer"

        // 4. Parse SignerInfo & verify signature
        guard let signerInfosSet = sdFields.last(where: { $0.tagValue == 0x31 }),
              let signerInfo = signerInfosSet.children.first(where: { $0.tagValue == 0x30 }) else {
            return PassiveAuthResult(
                status: .failed("EF.SOD contains no SignerInfo."),
                dataGroupHashResults: dgResults,
                digestAlgorithm: digestName(for: hashAlgOID),
                documentSignerSubject: dsSubject,
                details: "SignedData.signerInfos missing."
            )
        }

        let siChildren = signerInfo.children
        guard siChildren.count >= 5,
              let siDigestSeq = siChildren.dropFirst(2).first(where: { $0.tagValue == 0x30 }),
              let siDigestOIDNode = siDigestSeq.children.first(where: { $0.tagValue == 0x06 }),
              let siDigestOID = ASN1Parser.decodeOID(siDigestOIDNode.value),
              let siHashFunc = digestFunction(for: siDigestOID) else {
            return PassiveAuthResult(
                status: .failed("Invalid SignerInfo digest algorithm."),
                dataGroupHashResults: dgResults,
                digestAlgorithm: digestName(for: hashAlgOID),
                documentSignerSubject: dsSubject,
                details: "Could not parse SignerInfo."
            )
        }

        let signedAttrsNode = siChildren.first(where: { $0.tagValue == 0xA0 })
        // signatureAlgorithm is the SEQUENCE right before the OCTET STRING signature
        guard let sigOctetIndex = siChildren.lastIndex(where: { $0.tagValue == 0x04 }),
              sigOctetIndex >= 1,
              siChildren[sigOctetIndex - 1].tagValue == 0x30,
              let sigAlgOIDNode = siChildren[sigOctetIndex - 1].children.first(where: { $0.tagValue == 0x06 }),
              let sigAlgOID = ASN1Parser.decodeOID(sigAlgOIDNode.value) else {
            return PassiveAuthResult(
                status: .failed("Invalid SignerInfo signature fields."),
                dataGroupHashResults: dgResults,
                digestAlgorithm: digestName(for: hashAlgOID),
                documentSignerSubject: dsSubject,
                details: "Missing signatureAlgorithm or signature value."
            )
        }

        let signatureBytes = siChildren[sigOctetIndex].value
        let dataToVerify: [UInt8]
        if let signedAttrs = signedAttrsNode {
            // Verify messageDigest attribute equals hash(LDSSecurityObject)
            let expectedMsgDigest = siHashFunc(ldsBytes)
            guard let msgDigest = extractMessageDigest(from: signedAttrs),
                  msgDigest == expectedMsgDigest else {
                return PassiveAuthResult(
                    status: .failed("EF.SOD signedAttrs messageDigest mismatch."),
                    dataGroupHashResults: dgResults,
                    digestAlgorithm: digestName(for: hashAlgOID),
                    signatureAlgorithm: sigAlgOID,
                    documentSignerSubject: dsSubject,
                    details: "LDSSecurityObject hash does not match CMS messageDigest attribute."
                )
            }
            // Per RFC 5652 §5.4: replace implicit [0] tag (0xA0) with SET tag (0x31)
            dataToVerify = ASN1Parser.encodeTLV(tag: [0x31], value: signedAttrs.value)
        } else {
            dataToVerify = ldsBytes
        }

        let sigValid = verifyCMSSignature(
            cert: dsCert,
            message: dataToVerify,
            signature: signatureBytes,
            digestOID: siDigestOID,
            signatureAlgOID: sigAlgOID
        )

        guard sigValid else {
            return PassiveAuthResult(
                status: .failed("Document Signer signature verification failed."),
                dataGroupHashResults: dgResults,
                digestAlgorithm: digestName(for: hashAlgOID),
                signatureAlgorithm: sigAlgOID,
                documentSignerSubject: dsSubject,
                isSignatureValid: false,
                details: "CMS signature did not verify against Document Signer public key."
            )
        }

        // 5. Verify Document Signer certificate against CSCA trust store
        let chainResult = trustStore.verifyDocumentSignerCertificate(dsCert, referenceDate: referenceDate)
        switch chainResult {
        case .trusted(let anchorSubject, let expired):
            return PassiveAuthResult(
                status: .verified,
                dataGroupHashResults: dgResults,
                digestAlgorithm: digestName(for: hashAlgOID),
                signatureAlgorithm: sigAlgOID,
                documentSignerSubject: dsSubject,
                trustedCSCASubject: anchorSubject,
                isDocumentSignerExpired: expired,
                isSignatureValid: true,
                details: expired
                    ? "Verified against CSCA (\(anchorSubject)). Note: DS certificate expired."
                    : "Verified against CSCA (\(anchorSubject))."
            )
        case .untrusted(let reason):
            if trustStore.count == 0 {
                return PassiveAuthResult(
                    status: .hashesAndSignatureValidNoCSCA,
                    dataGroupHashResults: dgResults,
                    digestAlgorithm: digestName(for: hashAlgOID),
                    signatureAlgorithm: sigAlgOID,
                    documentSignerSubject: dsSubject,
                    isSignatureValid: true,
                    details: "Data group hashes and EF.SOD signature are valid. Load a CSCA Master List to verify issuer authenticity."
                )
            }
            return PassiveAuthResult(
                status: .failed("Untrusted issuer: \(reason)"),
                dataGroupHashResults: dgResults,
                digestAlgorithm: digestName(for: hashAlgOID),
                signatureAlgorithm: sigAlgOID,
                documentSignerSubject: dsSubject,
                isSignatureValid: true,
                details: "DS signature valid, but certificate chain failed: \(reason)"
            )
        }
    }

    private static func extractMessageDigest(from signedAttrs: TLVNode) -> [UInt8]? {
        for attr in signedAttrs.children where attr.tagValue == 0x30 {
            guard attr.children.count >= 2,
                  attr.children[0].tagValue == 0x06,
                  ASN1Parser.decodeOID(attr.children[0].value) == "1.2.840.113549.1.9.4",
                  let valSet = attr.children.first(where: { $0.tagValue == 0x31 }),
                  let octet = valSet.children.first(where: { $0.tagValue == 0x04 }) else {
                continue
            }
            return octet.value
        }
        return nil
    }

    private static func verifyCMSSignature(
        cert: SecCertificate,
        message: [UInt8],
        signature: [UInt8],
        digestOID: String,
        signatureAlgOID: String
    ) -> Bool {
        guard let pubKey = SecCertificateCopyKey(cert) else { return false }

        // Select matching SecKeyAlgorithm for RSA PKCS#1 v1.5, RSA-PSS, or ECDSA
        let candidates = secKeyAlgorithms(digestOID: digestOID, signatureAlgOID: signatureAlgOID)
        for alg in candidates {
            guard SecKeyIsAlgorithmSupported(pubKey, .verify, alg) else { continue }
            var err: Unmanaged<CFError>?
            if SecKeyVerifySignature(pubKey, alg, Data(message) as CFData, Data(signature) as CFData, &err) {
                return true
            }
        }

        // Fallback for Brainpool ECDSA certificates (not supported by Apple SecKey)
        if let der = SecCertificateCopyData(cert) as Data?,
           let (curveId, pubPoint) = extractECPublicKeyFromCert(derBytes: [UInt8](der)),
           let digest = digestFunction(for: digestOID)?(message),
           let (r, s) = parseDERECDSASignature(signature) {
            return PassportCrypto.ecdsaVerifyDigest(
                curveId: curveId,
                pubUncompressed: pubPoint,
                digest: digest,
                sigR: r,
                sigS: s
            )
        }
        return false
    }

    private static func secKeyAlgorithms(digestOID: String, signatureAlgOID: String) -> [SecKeyAlgorithm] {
        let isPSS = (signatureAlgOID == "1.2.840.113549.1.1.10")
        let isECDSA = signatureAlgOID.hasPrefix("1.2.840.10045.4.")
        let isRSA = signatureAlgOID.hasPrefix("1.2.840.113549.1.1.") && !isPSS

        switch digestOID {
        case "1.3.14.3.2.26": // SHA-1
            if isPSS { return [.rsaSignatureMessagePSSSHA1] }
            if isECDSA { return [.ecdsaSignatureMessageX962SHA1] }
            if isRSA { return [.rsaSignatureMessagePKCS1v15SHA1] }
            return [.rsaSignatureMessagePKCS1v15SHA1, .ecdsaSignatureMessageX962SHA1]
        case "2.16.840.1.101.3.4.2.4": // SHA-224
            if isPSS { return [.rsaSignatureMessagePSSSHA224] }
            if isECDSA { return [.ecdsaSignatureMessageX962SHA224] }
            return [.rsaSignatureMessagePKCS1v15SHA224, .ecdsaSignatureMessageX962SHA224]
        case "2.16.840.1.101.3.4.2.1": // SHA-256
            if isPSS { return [.rsaSignatureMessagePSSSHA256] }
            if isECDSA { return [.ecdsaSignatureMessageX962SHA256] }
            return [.rsaSignatureMessagePKCS1v15SHA256, .ecdsaSignatureMessageX962SHA256, .rsaSignatureMessagePSSSHA256]
        case "2.16.840.1.101.3.4.2.2": // SHA-384
            if isPSS { return [.rsaSignatureMessagePSSSHA384] }
            if isECDSA { return [.ecdsaSignatureMessageX962SHA384] }
            return [.rsaSignatureMessagePKCS1v15SHA384, .ecdsaSignatureMessageX962SHA384, .rsaSignatureMessagePSSSHA384]
        case "2.16.840.1.101.3.4.2.3": // SHA-512
            if isPSS { return [.rsaSignatureMessagePSSSHA512] }
            if isECDSA { return [.ecdsaSignatureMessageX962SHA512] }
            return [.rsaSignatureMessagePKCS1v15SHA512, .ecdsaSignatureMessageX962SHA512, .rsaSignatureMessagePSSSHA512]
        default:
            return []
        }
    }

    private static func extractECPublicKeyFromCert(derBytes: [UInt8]) -> (curveId: Int, pubPoint: [UInt8])? {
        let top = ASN1Parser.parse(bytes: derBytes)
        guard let certSeq = top.first(where: { $0.tagValue == 0x30 }),
              let tbs = certSeq.children.first(where: { $0.tagValue == 0x30 }) else {
            return nil
        }
        for child in tbs.children where child.tagValue == 0x30 && child.children.count == 2 {
            let algSeq = child.children[0]
            let bitStr = child.children[1]
            if algSeq.tagValue == 0x30,
               bitStr.tagValue == 0x03,
               bitStr.value.count >= 2,
               let algOIDNode = algSeq.children.first(where: { $0.tagValue == 0x06 }),
               ASN1Parser.decodeOID(algOIDNode.value) == "1.2.840.10045.2.1",
               let curveId = ActiveAuthenticator.resolveCurveId(fromAlgSeq: algSeq) {
                return (curveId, Array(bitStr.value.dropFirst()))
            }
        }
        return nil
    }

    public static func parseDERECDSASignature(_ bytes: [UInt8]) -> (r: [UInt8], s: [UInt8])? {
        let nodes = ASN1Parser.parse(bytes: bytes)
        guard let seq = nodes.first(where: { $0.tagValue == 0x30 }),
              seq.children.count >= 2,
              seq.children[0].tagValue == 0x02,
              seq.children[1].tagValue == 0x02 else {
            return nil
        }
        return (stripLeadingZero(seq.children[0].value), stripLeadingZero(seq.children[1].value))
    }

    private static func stripLeadingZero(_ bytes: [UInt8]) -> [UInt8] {
        var b = bytes
        while b.count > 1 && b[0] == 0x00 {
            b.removeFirst()
        }
        return b
    }

    public static func digestFunction(for oid: String) -> (([UInt8]) -> [UInt8])? {
        switch oid {
        case "1.3.14.3.2.26":          return PassportCrypto.sha1
        case "2.16.840.1.101.3.4.2.1": return PassportCrypto.sha256
        case "2.16.840.1.101.3.4.2.2": return PassportCrypto.sha384
        case "2.16.840.1.101.3.4.2.3": return PassportCrypto.sha512
        default: return nil
        }
    }

    public static func digestName(for oid: String) -> String {
        switch oid {
        case "1.3.14.3.2.26":          return "SHA-1"
        case "2.16.840.1.101.3.4.2.1": return "SHA-256"
        case "2.16.840.1.101.3.4.2.2": return "SHA-384"
        case "2.16.840.1.101.3.4.2.3": return "SHA-512"
        default: return oid
        }
    }

    private static func decodeSmallInt(_ bytes: [UInt8]) -> Int? {
        guard !bytes.isEmpty && bytes.count <= 4 else { return nil }
        var v = 0
        for b in bytes { v = (v << 8) | Int(b) }
        return v
    }
}
