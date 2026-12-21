import Foundation
import Security

public enum TerminalAuthStatus: Equatable {
    case passed
    case failed(String)
    case noCredentials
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
        case .noCredentials: return "NO CREDS"
        case .notSupported: return "N/A"
        case .notPerformed: return "NOT RUN"
        }
    }
}

public struct TerminalAuthResult: Equatable, Error {
    public let status: TerminalAuthStatus
    public let details: String

    public init(status: TerminalAuthStatus, details: String = "") {
        self.status = status
        self.details = details
    }

    public static let notPerformed = TerminalAuthResult(status: .notPerformed, details: "Terminal Authentication was not run.")
    public static let noCredentials = TerminalAuthResult(status: .noCredentials, details: "Supply authorized CVC chain and terminal private key via PassportNFCReader.eacCredentials to run TA (DG3/DG4).")
    public static let notSupported = TerminalAuthResult(status: .notSupported, details: "Chip does not expose Terminal Authentication in EF.DG14.")
}

/// Implements EAC Terminal Authentication (TA) per BSI TR-03110 Part 1 / ICAO Doc 9303.
/// Requires runtime-supplied authorized `EACCredentials` (CVC chain + IS terminal private key).
public enum TerminalAuthentication {

    public static func perform(
        credentials: EACCredentials,
        dg14: DG14SecurityInfos,
        idPICC: [UInt8],
        sendAPDU: @escaping (APDUCommand, @escaping (APDUResponse, Error?) -> Void) -> Void,
        completion: @escaping (TerminalAuthResult) -> Void
    ) {
        guard !dg14.terminalAuthInfos.isEmpty else {
            completion(.notSupported)
            return
        }
        guard !credentials.certificateChain.isEmpty, let terminalCert = credentials.terminalCertificate else {
            completion(.noCredentials)
            return
        }

        // Step 1: Verify CVC certificate chain on the chip (MSE:Set DST + PSO:Verify Certificate)
        verifyCertificateChain(
            credentials.certificateChain,
            sendAPDU: sendAPDU
        ) { chainResult in
            if case .failure(let err) = chainResult {
                completion(err)
                return
            }

            // Step 2: MSE:Set AT (CLA=00, INS=22, P1=81, P2=A4)
            var mseData = ASN1Parser.encodeTLV(tag: [0x83], value: terminalCert.holderReference)
            if let oidStr = terminalCert.publicKeyOID, let oidBytes = ASN1Parser.encodeOID(oidStr) {
                mseData.append(contentsOf: ASN1Parser.encodeTLV(tag: [0x80], value: oidBytes))
            }
            if let chat = credentials.chatOverride ?? terminalCert.chat {
                mseData.append(contentsOf: chat)
            }
            let mseAt = APDUCommand(cla: 0x00, ins: 0x22, p1: 0x81, p2: 0xA4, data: mseData)

            sendAPDU(mseAt) { response, error in
                guard error == nil, response.isSuccess else {
                    completion(TerminalAuthResult(status: .failed(String(format: "TA MSE:Set AT failed (SW=%04X).", response.sw))))
                    return
                }

                // Step 3: GET CHALLENGE (8 bytes)
                let getChallenge = APDUCommand(cla: 0x00, ins: 0x84, p1: 0x00, p2: 0x00, le: 8)
                sendAPDU(getChallenge) { response, error in
                    guard error == nil, response.isSuccess, response.data.count == 8 else {
                        completion(TerminalAuthResult(status: .failed("TA GET CHALLENGE failed.")))
                        return
                    }
                    let rPICC = response.data

                    // Step 4: Sign (ID_PICC || rPICC) with terminal private key and send EXTERNAL AUTHENTICATE
                    let messageToSign = idPICC + rPICC
                    guard let signature = signChallenge(
                        message: messageToSign,
                        privateKey: credentials.terminalPrivateKey,
                        explicitAlgorithm: credentials.signatureAlgorithm,
                        certOID: terminalCert.publicKeyOID
                    ) else {
                        completion(TerminalAuthResult(status: .failed("Failed to sign TA challenge with terminal private key.")))
                        return
                    }

                    let extAuth = APDUCommand(cla: 0x00, ins: 0x82, p1: 0x00, p2: 0x00, data: signature)
                    sendAPDU(extAuth) { response, error in
                        if error == nil && response.isSuccess {
                            completion(TerminalAuthResult(status: .passed, details: "Terminal authenticated with chip using supplied CVC credentials."))
                        } else {
                            completion(TerminalAuthResult(status: .failed(String(format: "TA EXTERNAL AUTHENTICATE failed (SW=%04X).", response.sw))))
                        }
                    }
                }
            }
        }
    }

    private static func verifyCertificateChain(
        _ remaining: [CVCCertificate],
        sendAPDU: @escaping (APDUCommand, @escaping (APDUResponse, Error?) -> Void) -> Void,
        completion: @escaping (Result<Void, TerminalAuthResult>) -> Void
    ) {
        guard let cert = remaining.first else {
            completion(.success(()))
            return
        }
        let rest = Array(remaining.dropFirst())

        // MSE:Set DST (CLA=00, INS=22, P1=81, P2=B6): 0x83 <CAR>
        let mseDst = APDUCommand(
            cla: 0x00, ins: 0x22, p1: 0x81, p2: 0xB6,
            data: ASN1Parser.encodeTLV(tag: [0x83], value: cert.authorityReference)
        )
        sendAPDU(mseDst) { response, error in
            guard error == nil, response.isSuccess else {
                completion(.failure(TerminalAuthResult(status: .failed(String(format: "TA MSE:Set DST failed (SW=%04X).", response.sw)))))
                return
            }

            // PSO:Verify Certificate (CLA=00, INS=2A, P1=00, P2=BE): bodyTLV || signatureTLV
            let pso = APDUCommand(cla: 0x00, ins: 0x2A, p1: 0x00, p2: 0xBE, data: cert.bodyTLV + cert.signatureTLV)
            sendAPDU(pso) { response, error in
                guard error == nil, response.isSuccess else {
                    completion(.failure(TerminalAuthResult(status: .failed(String(format: "TA PSO:Verify Certificate failed (SW=%04X).", response.sw)))))
                    return
                }
                verifyCertificateChain(rest, sendAPDU: sendAPDU, completion: completion)
            }
        }
    }

    private static func signChallenge(
        message: [UInt8],
        privateKey: SecKey,
        explicitAlgorithm: SecKeyAlgorithm?,
        certOID: String?
    ) -> [UInt8]? {
        let alg = explicitAlgorithm ?? inferAlgorithm(fromOID: certOID, privateKey: privateKey)
        guard let selectedAlg = alg,
              SecKeyIsAlgorithmSupported(privateKey, .sign, selectedAlg) else {
            return nil
        }

        var err: Unmanaged<CFError>?
        guard let sigCF = SecKeyCreateSignature(privateKey, selectedAlg, Data(message) as CFData, &err) else {
            return nil
        }
        let sigBytes = [UInt8](sigCF as Data)

        // TR-03110 expects raw (r || s) for ECDSA signatures rather than ASN.1 DER
        if (selectedAlg.rawValue as String).lowercased().contains("ecdsa"),
           let (r, s) = PassiveAuthenticator.parseDERECDSASignature(sigBytes) {
            let keyAttrs = SecKeyCopyAttributes(privateKey) as? [CFString: Any]
            let keyBits = (keyAttrs?[kSecAttrKeySizeInBits] as? Int) ?? 256
            let fieldLen = max((keyBits + 7) / 8, max(r.count, s.count))
            return leftPad(r, to: fieldLen) + leftPad(s, to: fieldLen)
        }
        return sigBytes
    }

    private static func inferAlgorithm(fromOID oid: String?, privateKey: SecKey) -> SecKeyAlgorithm? {
        if let oid = oid {
            switch oid {
            case "0.4.0.127.0.7.2.2.2.2.1": return .ecdsaSignatureMessageX962SHA1
            case "0.4.0.127.0.7.2.2.2.2.2": return .ecdsaSignatureMessageX962SHA224
            case "0.4.0.127.0.7.2.2.2.2.3": return .ecdsaSignatureMessageX962SHA256
            case "0.4.0.127.0.7.2.2.2.2.4": return .ecdsaSignatureMessageX962SHA384
            case "0.4.0.127.0.7.2.2.2.2.5": return .ecdsaSignatureMessageX962SHA512
            case "0.4.0.127.0.7.2.2.2.1.1": return .rsaSignatureMessagePKCS1v15SHA1
            case "0.4.0.127.0.7.2.2.2.1.2": return .rsaSignatureMessagePKCS1v15SHA256
            case "0.4.0.127.0.7.2.2.2.1.3": return .rsaSignatureMessagePSSSHA1
            case "0.4.0.127.0.7.2.2.2.1.4": return .rsaSignatureMessagePSSSHA256
            case "0.4.0.127.0.7.2.2.2.1.5": return .rsaSignatureMessagePSSSHA512
            default: break
            }
        }
        if SecKeyIsAlgorithmSupported(privateKey, .sign, .ecdsaSignatureMessageX962SHA256) {
            return .ecdsaSignatureMessageX962SHA256
        }
        if SecKeyIsAlgorithmSupported(privateKey, .sign, .rsaSignatureMessagePKCS1v15SHA256) {
            return .rsaSignatureMessagePKCS1v15SHA256
        }
        return nil
    }

    private static func leftPad(_ bytes: [UInt8], to length: Int) -> [UInt8] {
        if bytes.count >= length { return Array(bytes.suffix(length)) }
        return [UInt8](repeating: 0, count: length - bytes.count) + bytes
    }
}
