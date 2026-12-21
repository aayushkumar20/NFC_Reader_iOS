import Foundation
import Security

/// Parsed Card Verifiable Certificate (CVC) per BSI TR-03110 Part 3.
public struct CVCCertificate: Equatable {
    public let rawDER: [UInt8]
    public let bodyTLV: [UInt8]          // Full 0x7F4E TLV bytes
    public let signatureTLV: [UInt8]     // Full 0x5F37 TLV bytes
    public let authorityReference: [UInt8] // Tag 0x42 (CAR)
    public let holderReference: [UInt8]    // Tag 0x5F20 (CHR)
    public let publicKeyOID: String?       // Tag 0x06 inside 0x7F49
    public let chat: [UInt8]?              // Tag 0x7F4C full TLV (optional)

    public static func parse(der: [UInt8]) -> CVCCertificate? {
        let top = ASN1Parser.parse(bytes: der)
        guard let certNode = top.first(where: { $0.tagValue == 0x7F21 }),
              let bodyNode = ASN1Parser.findDirectChild(tag: 0x7F4E, in: certNode),
              let sigNode = ASN1Parser.findDirectChild(tag: 0x5F37, in: certNode),
              let carNode = ASN1Parser.findDirectChild(tag: 0x42, in: bodyNode),
              let chrNode = ASN1Parser.findDirectChild(tag: 0x5F20, in: bodyNode) else {
            return nil
        }

        var pkOID: String? = nil
        if let pkNode = ASN1Parser.findDirectChild(tag: 0x7F49, in: bodyNode),
           let oidNode = ASN1Parser.findDirectChild(tag: 0x06, in: pkNode) {
            pkOID = ASN1Parser.decodeOID(oidNode.value)
        }

        let chatTLV = ASN1Parser.findDirectChild(tag: 0x7F4C, in: bodyNode)?.rawBytes

        return CVCCertificate(
            rawDER: certNode.rawBytes,
            bodyTLV: bodyNode.rawBytes,
            signatureTLV: sigNode.rawBytes,
            authorityReference: carNode.value,
            holderReference: chrNode.value,
            publicKeyOID: pkOID,
            chat: chatTLV
        )
    }
}

/// Runtime-supplied authorized EAC credentials (CVC certificate chain + Inspection System private key).
/// Pass an instance to `PassportNFCReader.eacCredentials` to enable Terminal Authentication (DG3/DG4).
/// No restricted government private keys are bundled in this library.
public struct EACCredentials {
    /// Ordered CVC certificates from DV/link certificate down to the Inspection System (IS) terminal certificate.
    public let certificateChain: [CVCCertificate]
    /// Terminal private key matching the last (IS) certificate in `certificateChain`.
    public let terminalPrivateKey: SecKey
    /// Optional explicit CHAT (tag 0x7F4C full TLV) override. If nil, uses the IS certificate's CHAT when present.
    public let chatOverride: [UInt8]?
    /// Optional Terminal Authentication algorithm override (defaults to inferring from key type & certificate OID).
    public let signatureAlgorithm: SecKeyAlgorithm?

    public init(
        certificateChain: [CVCCertificate],
        terminalPrivateKey: SecKey,
        chatOverride: [UInt8]? = nil,
        signatureAlgorithm: SecKeyAlgorithm? = nil
    ) {
        self.certificateChain = certificateChain
        self.terminalPrivateKey = terminalPrivateKey
        self.chatOverride = chatOverride
        self.signatureAlgorithm = signatureAlgorithm
    }

    /// Convenience loader from DER-encoded `.cvcert` files and an authorized raw/DER private key.
    public static func load(
        certificateURLs: [URL],
        privateKeyURL: URL,
        keyType: CFString = kSecAttrKeyTypeECSECPrimeRandom,
        keySizeInBits: Int = 256,
        chatOverride: [UInt8]? = nil,
        signatureAlgorithm: SecKeyAlgorithm? = nil
    ) -> EACCredentials? {
        var chain: [CVCCertificate] = []
        for url in certificateURLs {
            guard let data = try? Data(contentsOf: url),
                  let cert = CVCCertificate.parse(der: [UInt8](data)) else {
                return nil
            }
            chain.append(cert)
        }
        guard !chain.isEmpty,
              let keyData = try? Data(contentsOf: privateKeyURL) else {
            return nil
        }

        let attrs: [String: Any] = [
            kSecAttrKeyType as String: keyType,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits as String: keySizeInBits
        ]
        var err: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(keyData as CFData, attrs as CFDictionary, &err) else {
            return nil
        }

        return EACCredentials(
            certificateChain: chain,
            terminalPrivateKey: secKey,
            chatOverride: chatOverride,
            signatureAlgorithm: signatureAlgorithm
        )
    }

    public var terminalCertificate: CVCCertificate? {
        return certificateChain.last
    }
}
