import Foundation
import CoreNFC
import UIKit

public enum PassportReaderError: Error, LocalizedError {
    case connectionFailed
    case invalidTag
    case selectApplicationFailed
    case mutualAuthenticationFailed
    case paceAuthenticationFailed(String)
    case secureMessagingError
    case fileReadError(String)
    case parsingError
    case userCancelled
    case tagError(String)

    public var errorDescription: String? {
        switch self {
        case .connectionFailed: return "Failed to connect to the passport chip."
        case .invalidTag: return "The scanned tag is not a valid ICAO document."
        case .selectApplicationFailed: return "Could not access the passport application on the chip."
        case .mutualAuthenticationFailed: return "Authentication failed. The MRZ keys might be incorrect."
        case .paceAuthenticationFailed(let msg): return "PACE authentication failed: \(msg)"
        case .secureMessagingError: return "Secure messaging encryption or MAC verification failed."
        case .fileReadError(let file): return "Failed to read data group: \(file)."
        case .parsingError: return "Failed to parse data group details."
        case .userCancelled: return "NFC reading session was cancelled by the user."
        case .tagError(let msg): return "Chip error: \(msg)"
        }
    }
}

public enum PassportAuthKey: Hashable {
    case mrz(documentNumber: String, birthDateString: String, expiryDateString: String)
    case customHex(kEncHex: String, kMacHex: String)
    case can(String)
    case none
}

public class PassportNFCReader: NSObject, NFCTagReaderSessionDelegate {

    private var session: NFCTagReaderSession?
    private var mrz: ParsedMRZ?
    private var authKey: PassportAuthKey = .none

    // Active Secure Messaging channel (supports 3DES for BAC/PACE-3DES and AES-128/192/256 for PACE-AES)
    private var secureChannel: SecureMessagingChannel?
    private var authProtocolUsed: String = "None"
    private var isChipAuthenticated = false

    // Trust store used for Passive Authentication
    public var trustStore: CSCACertificateStore = .shared

    // Optional authorized EAC credentials (CVC chain + terminal private key) for TA (DG3/DG4)
    public var eacCredentials: EACCredentials?

    // Callbacks
    public var onProgress: ((String, Double) -> Void)?
    public var onCompletion: ((DocumentData) -> Void)?
    public var onError: ((PassportReaderError) -> Void)?

    public func startReading(mrz: ParsedMRZ) {
        let derivedKey = PassportAuthKey.mrz(
            documentNumber: mrz.documentNumber,
            birthDateString: mrz.birthDateString,
            expiryDateString: mrz.expiryDateString
        )
        self.startReading(mrz: mrz, authKey: derivedKey)
    }

    public func startReading(mrz: ParsedMRZ?, authKey: PassportAuthKey) {
        self.mrz = mrz
        self.authKey = authKey
        self.secureChannel = nil
        self.authProtocolUsed = "None"
        self.isChipAuthenticated = false

        if trustStore.count == 0 {
            trustStore.loadFromBundle(.main)
        }

        guard NFCTagReaderSession.readingAvailable else {
            self.onError?(.connectionFailed)
            return
        }

        session = NFCTagReaderSession(pollingOption: .iso14443, delegate: self, queue: nil)
        session?.alertMessage = "Hold your iPhone near the passport/ID card chip."
        session?.begin()
    }

    // MARK: - NFCTagReaderSessionDelegate

    public func tagReaderSessionDidBecomeActive(_ session: NFCTagReaderSession) {
        updateProgress("Connecting to chip...", progress: 0.08)
    }

    public func tagReaderSession(_ session: NFCTagReaderSession, didInvalidateWithError error: Error) {
        let nfcError = error as NSError
        if nfcError.code == 200 {
            self.onError?(.userCancelled)
        } else {
            self.onError?(.tagError(error.localizedDescription))
        }
    }

    public func tagReaderSession(_ session: NFCTagReaderSession, didDetect tags: [NFCTag]) {
        guard let tag = tags.first else { return }

        session.connect(to: tag) { [weak self] error in
            guard let self = self else { return }
            if let error = error {
                session.invalidate(errorMessage: "Connection failed: \(error.localizedDescription)")
                self.onError?(.connectionFailed)
                return
            }

            guard case let .iso7816(iso7816Tag) = tag else {
                session.invalidate(errorMessage: "Invalid document chip.")
                self.onError?(.invalidTag)
                return
            }

            self.authenticateAndRead(tag: iso7816Tag, session: session)
        }
    }

    // MARK: - Authentication Sequence (PACE first, BAC fallback)

    private func authenticateAndRead(tag: NFCISO7816Tag, session: NFCTagReaderSession) {
        if case .none = authKey {
            authProtocolUsed = "Plain"
            selectPassportApplication(tag: tag, session: session) { [weak self] ok in
                guard let self = self, ok else { return }
                self.updateProgress("Reading chip data directly (No Auth)...", progress: 0.35)
                self.readAllDocumentData(tag: tag, session: session)
            }
            return
        }

        // For .customHex, skip PACE and go directly to BAC
        if case .customHex = authKey {
            selectPassportApplication(tag: tag, session: session) { [weak self] ok in
                guard let self = self, ok else { return }
                self.updateProgress("Establishing BAC (Custom Hex Keys)...", progress: 0.25)
                self.performBAC(tag: tag, session: session)
            }
            return
        }

        // 1. Read EF.CardAccess (01 1C) from Master File before selecting eMRTD AID (ICAO 9303 Part 11 §4.4)
        updateProgress("Checking PACE support (EF.CardAccess)...", progress: 0.15)
        readPassportFile(tag: tag, fileId: [0x01, 0x1C], useSecure: false) { [weak self] cardAccessBytes in
            guard let self = self else { return }

            if let cardAccess = cardAccessBytes {
                let paceInfos = SecurityInfosParser.parsePACEInfos(from: cardAccess)
                if let bestPACE = SecurityInfosParser.selectBestPACEInfo(from: paceInfos) {
                    self.attemptPACE(bestPACE, tag: tag, session: session)
                    return
                }
            }

            // No supported PACE found
            if case .can = self.authKey {
                let msg = "Document does not advertise supported PACE parameters for CAN authentication."
                session.invalidate(errorMessage: msg)
                self.onError?(.paceAuthenticationFailed(msg))
                return
            }

            // Fall back to BAC (MRZ)
            self.selectPassportApplication(tag: tag, session: session) { ok in
                guard ok else { return }
                self.updateProgress("Establishing secure channel (BAC)...", progress: 0.25)
                self.performBAC(tag: tag, session: session)
            }
        }
    }

    private func attemptPACE(_ paceInfo: PACEInfo, tag: NFCISO7816Tag, session: NFCTagReaderSession) {
        let passwordBytes: [UInt8]
        let passwordType: PACEPasswordType

        switch authKey {
        case .mrz(let docNumber, let dob, let doe):
            let mrzInfo = PassportCrypto.buildMRZInfo(docNumber: docNumber, dob: dob, doe: doe)
            passwordBytes = Array(mrzInfo.utf8)
            passwordType = .mrz
        case .can(let canString):
            passwordBytes = Array(canString.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
            passwordType = .can
        default:
            return
        }

        let label = "PACE-\(paceInfo.agreement.rawValue)-\(paceInfo.mapping.rawValue)-\(paceInfo.cipher.rawValue)"
        updateProgress("Authenticating via \(label)...", progress: 0.22)

        PACEProtocol.perform(
            paceInfo: paceInfo,
            passwordBytes: passwordBytes,
            passwordType: passwordType,
            sendAPDU: { [weak self] cmd, cb in
                self?.sendPlainAPDU(tag: tag, command: cmd, completion: cb)
            },
            completion: { [weak self] result in
                guard let self = self else { return }
                switch result {
                case .success(let channel):
                    self.secureChannel = channel
                    self.authProtocolUsed = label
                    self.isChipAuthenticated = true
                    self.updateProgress("PACE secure channel established.", progress: 0.32)

                    // Select eMRTD AID over the established PACE secure channel
                    self.selectPassportApplication(tag: tag, session: session) { ok in
                        guard ok else { return }
                        self.readAllDocumentData(tag: tag, session: session)
                    }

                case .failure(let error):
                    // If MRZ credentials were used, gracefully fall back to BAC on older/hybrid chips
                    if case .mrz = self.authKey {
                        self.secureChannel = nil
                        self.selectPassportApplication(tag: tag, session: session) { ok in
                            guard ok else { return }
                            self.updateProgress("Falling back to BAC...", progress: 0.28)
                            self.performBAC(tag: tag, session: session)
                        }
                    } else {
                        let msg = error.localizedDescription
                        session.invalidate(errorMessage: msg)
                        self.onError?(.paceAuthenticationFailed(msg))
                    }
                }
            }
        )
    }

    private func selectPassportApplication(tag: NFCISO7816Tag, session: NFCTagReaderSession, completion: @escaping (Bool) -> Void) {
        let selectApp = APDUCommand(
            cla: 0x00,
            ins: 0xA4,
            p1: 0x04,
            p2: 0x0C,
            data: [0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01]
        )

        let useSecure = (secureChannel != nil)
        let transport: (NFCISO7816Tag, APDUCommand, @escaping (APDUResponse, Error?) -> Void) -> Void =
            useSecure ? sendSecureAPDU : sendPlainAPDU

        transport(tag, selectApp) { [weak self] response, error in
            guard let self = self else { completion(false); return }
            if error != nil || !response.isSuccess {
                session.invalidate(errorMessage: "Failed to access passport application.")
                self.onError?(.selectApplicationFailed)
                completion(false)
                return
            }
            completion(true)
        }
    }

    private func performBAC(tag: NFCISO7816Tag, session: NFCTagReaderSession) {
        let kEnc: [UInt8]
        let kMac: [UInt8]

        switch authKey {
        case .mrz(let docNumber, let birthDateString, let expiryDateString):
            let (derivedEnc, derivedMac) = PassportCrypto.deriveBACKeys(
                docNumber: docNumber,
                dob: birthDateString,
                doe: expiryDateString
            )
            kEnc = derivedEnc
            kMac = derivedMac

        case .customHex(let kEncHex, let kMacHex):
            guard let parsedEnc = PassportCrypto.hexToBytes(kEncHex),
                  let parsedMac = PassportCrypto.hexToBytes(kMacHex),
                  parsedEnc.count == 16, parsedMac.count == 16 else {
                session.invalidate(errorMessage: "Invalid custom 16-byte hex keys.")
                self.onError?(.mutualAuthenticationFailed)
                return
            }
            kEnc = parsedEnc
            kMac = parsedMac

        default:
            session.invalidate(errorMessage: "Unsupported credentials for BAC.")
            self.onError?(.mutualAuthenticationFailed)
            return
        }

        let getChallenge = APDUCommand(cla: 0x00, ins: 0x84, p1: 0x00, p2: 0x00, le: 8)
        sendPlainAPDU(tag: tag, command: getChallenge) { [weak self] response, _ in
            guard let self = self else { return }
            guard response.isSuccess, response.data.count == 8 else {
                session.invalidate(errorMessage: "Failed to retrieve chip challenge.")
                self.onError?(.mutualAuthenticationFailed)
                return
            }
            let rPICC = response.data

            var rIFD = [UInt8](repeating: 0, count: 8)
            _ = SecRandomCopyBytes(kSecRandomDefault, rIFD.count, &rIFD)

            var kIFD = [UInt8](repeating: 0, count: 16)
            _ = SecRandomCopyBytes(kSecRandomDefault, kIFD.count, &kIFD)

            let s = rIFD + rPICC + kIFD
            let zeroes = [UInt8](repeating: 0, count: 8)
            guard let eIFD = PassportCrypto.encrypt3DESCBC(key: kEnc, iv: zeroes, data: s) else {
                session.invalidate(errorMessage: "Encryption failure.")
                self.onError?(.mutualAuthenticationFailed)
                return
            }

            let mIFD = PassportCrypto.mac3(eIFD, key: kMac)
            let mutAuth = APDUCommand(cla: 0x00, ins: 0x82, p1: 0x00, p2: 0x00, data: eIFD + mIFD, le: 40)

            self.sendPlainAPDU(tag: tag, command: mutAuth) { response, _ in
                guard response.isSuccess, response.data.count == 40 else {
                    session.invalidate(errorMessage: "Mutual authentication failed.")
                    self.onError?(.mutualAuthenticationFailed)
                    return
                }

                let ePICC = Array(response.data[0..<32])
                let mPICC = Array(response.data[32..<40])

                let calculatedMac = PassportCrypto.mac3(ePICC, key: kMac)
                guard mPICC == calculatedMac else {
                    session.invalidate(errorMessage: "Checksum verification failed.")
                    self.onError?(.mutualAuthenticationFailed)
                    return
                }

                guard let decrypted = PassportCrypto.decrypt3DESCBC(key: kEnc, iv: zeroes, data: ePICC) else {
                    session.invalidate(errorMessage: "Failed to decrypt response.")
                    self.onError?(.mutualAuthenticationFailed)
                    return
                }

                let piccChallenge = Array(decrypted[0..<8])
                let readerChallenge = Array(decrypted[8..<16])
                let kPICC = Array(decrypted[16..<32])

                guard readerChallenge == rIFD else {
                    session.invalidate(errorMessage: "Replay attack detected.")
                    self.onError?(.mutualAuthenticationFailed)
                    return
                }

                var kSeed = [UInt8](repeating: 0, count: 16)
                for i in 0..<16 {
                    kSeed[i] = kIFD[i] ^ kPICC[i]
                }

                let kSenc = PassportCrypto.deriveKDFKey(seed: kSeed, counter: 1, useSHA256: false, keyLength: 16, applyDESParity: true)
                let kSmac = PassportCrypto.deriveKDFKey(seed: kSeed, counter: 2, useSHA256: false, keyLength: 16, applyDESParity: true)
                let initialSSC = PassportCrypto.computeSSC(piccNonce: piccChallenge, ifdNonce: rIFD)

                self.secureChannel = SecureMessagingChannel(cipher: .tripleDES, kEnc: kSenc, kMac: kSmac, ssc: initialSSC)
                self.authProtocolUsed = "BAC-3DES"
                self.isChipAuthenticated = true

                self.updateProgress("BAC secure channel established.", progress: 0.35)
                self.readAllDocumentData(tag: tag, session: session)
            }
        }
    }

    // MARK: - Reading Data Groups + Validation + Authentication

    private func readAllDocumentData(tag: NFCISO7816Tag, session: NFCTagReaderSession) {
        let useSM = (secureChannel != nil)

        // Read EF.COM (01 1E) first to discover available Data Groups
        readPassportFile(tag: tag, fileId: [0x01, 0x1E], useSecure: useSM) { [weak self] comBytes in
            guard let self = self else { return }
            let comInfo = comBytes.flatMap { SecurityInfosParser.parseEFCOM(from: $0) }
            let availableTags = comInfo?.dataGroupTags ?? []
            let availableDGs = availableTags.compactMap { Self.dataGroupNumber(forTag: $0) }.sorted()

            // Read EF.DG1 (MRZ)
            self.updateProgress("Reading document details (DG1)...", progress: 0.42)
            self.readPassportFile(tag: tag, fileId: [0x01, 0x01], useSecure: useSM) { dg1Bytes in
                guard let dg1Bytes = dg1Bytes else {
                    session.invalidate(errorMessage: "Failed to read DG1.")
                    self.onError?(.fileReadError("DG1"))
                    return
                }

                // Read EF.DG2 (Face Photo)
                self.updateProgress("Reading face photo (DG2)...", progress: 0.55)
                self.readPassportFile(tag: tag, fileId: [0x01, 0x02], useSecure: useSM) { dg2Bytes in
                    guard let dg2Bytes = dg2Bytes else {
                        session.invalidate(errorMessage: "Failed to read DG2.")
                        self.onError?(.fileReadError("DG2"))
                        return
                    }

                    var dgMap: [Int: [UInt8]] = [1: dg1Bytes, 2: dg2Bytes]

                    // Read optional extra DGs (DG11, DG12, DG14, DG15) listed in EF.COM
                    var optionalQueue: [(num: Int, fileId: [UInt8])] = []
                    let candidateExtras: [(tag: UInt8, num: Int, fileId: [UInt8])] = [
                        (0x6B, 11, [0x01, 0x0B]),
                        (0x6C, 12, [0x01, 0x0C]),
                        (0x6E, 14, [0x01, 0x0E]),
                        (0x6F, 15, [0x01, 0x0F])
                    ]
                    for extra in candidateExtras {
                        if comInfo == nil || comInfo!.hasDataGroup(extra.tag) {
                            optionalQueue.append((extra.num, extra.fileId))
                        }
                    }

                    self.readOptionalDataGroups(tag: tag, queue: optionalQueue, useSecure: useSM, accumulated: dgMap) { allDGs in
                        dgMap = allDGs

                        // Run EAC Chip Authentication (and Terminal Authentication if eacCredentials supplied)
                        let dg14Infos = dgMap[14].map { SecurityInfosParser.parseDG14($0) }
                        let runPAAndAA: ([Int: [UInt8]], ChipAuthResult, TerminalAuthResult) -> Void = { finalDGs, caResult, taResult in
                            let currentSM = (self.secureChannel != nil)
                            self.updateProgress("Reading security object (EF.SOD)...", progress: 0.85)
                            self.readPassportFile(tag: tag, fileId: [0x01, 0x1D], useSecure: currentSM) { sodBytes in
                                let paResult: PassiveAuthResult
                                if let sodBytes = sodBytes {
                                    self.updateProgress("Verifying Passive Authentication...", progress: 0.90)
                                    paResult = PassiveAuthenticator.verify(
                                        sodBytes: sodBytes,
                                        dataGroups: finalDGs,
                                        trustStore: self.trustStore
                                    )
                                } else {
                                    paResult = PassiveAuthResult(status: .failed("EF.SOD could not be read from chip."), details: "Missing EF.SOD.")
                                }

                                if let dg15Bytes = finalDGs[15], let dg15Key = ActiveAuthenticator.parseDG15(dg15Bytes) {
                                    self.updateProgress("Verifying Active Authentication...", progress: 0.94)
                                    self.performActiveAuthentication(tag: tag, dg15Key: dg15Key, useSecure: currentSM) { aaResult in
                                        self.finishWithData(
                                            dg1: dg1Bytes,
                                            dg2: dg2Bytes,
                                            availableDGs: availableDGs,
                                            readDGs: finalDGs.keys.sorted(),
                                            passiveAuth: paResult,
                                            activeAuth: aaResult,
                                            chipAuth: caResult,
                                            terminalAuth: taResult,
                                            session: session
                                        )
                                    }
                                } else {
                                    self.finishWithData(
                                        dg1: dg1Bytes,
                                        dg2: dg2Bytes,
                                        availableDGs: availableDGs,
                                        readDGs: finalDGs.keys.sorted(),
                                        passiveAuth: paResult,
                                        activeAuth: .notSupported,
                                        chipAuth: caResult,
                                        terminalAuth: taResult,
                                        session: session
                                    )
                                }
                            }
                        }

                        if let dg14 = dg14Infos, !dg14.chipAuthInfos.isEmpty, useSM {
                            self.updateProgress("Performing Chip Authentication (EAC)...", progress: 0.78)
                            ChipAuthentication.perform(
                                dg14: dg14,
                                sendAPDU: { [weak self] cmd, cb in
                                    self?.sendSecureAPDU(tag: tag, command: cmd, completion: cb)
                                },
                                completion: { caOutcome in
                                    switch caOutcome {
                                    case .success(let caSession):
                                        self.secureChannel = caSession.channel
                                        if let creds = self.eacCredentials, !dg14.terminalAuthInfos.isEmpty {
                                            self.updateProgress("Performing Terminal Authentication (EAC)...", progress: 0.82)
                                            TerminalAuthentication.perform(
                                                credentials: creds,
                                                dg14: dg14,
                                                idPICC: caSession.idPICC,
                                                sendAPDU: { [weak self] cmd, cb in
                                                    self?.sendSecureAPDU(tag: tag, command: cmd, completion: cb)
                                                },
                                                completion: { taResult in
                                                    if taResult.status.isPassed {
                                                        var eacQueue: [(num: Int, fileId: [UInt8])] = []
                                                        if comInfo == nil || comInfo!.hasDataGroup(0x63) {
                                                            eacQueue.append((3, [0x01, 0x03])) // Fingerprints
                                                        }
                                                        if comInfo == nil || comInfo!.hasDataGroup(0x76) {
                                                            eacQueue.append((4, [0x01, 0x04])) // Iris
                                                        }
                                                        self.readOptionalDataGroups(tag: tag, queue: eacQueue, useSecure: true, accumulated: dgMap) { extendedDGs in
                                                            runPAAndAA(extendedDGs, caSession.result, taResult)
                                                        }
                                                    } else {
                                                        runPAAndAA(dgMap, caSession.result, taResult)
                                                    }
                                                }
                                            )
                                        } else {
                                            let taResult: TerminalAuthResult = dg14.terminalAuthInfos.isEmpty ? .notSupported : .noCredentials
                                            runPAAndAA(dgMap, caSession.result, taResult)
                                        }
                                    case .failure(let caErr):
                                        let taResult: TerminalAuthResult = dg14.terminalAuthInfos.isEmpty ? .notSupported : .notPerformed
                                        runPAAndAA(dgMap, caErr, taResult)
                                    }
                                }
                            )
                        } else {
                            let caResult: ChipAuthResult = .notSupported
                            let taResult: TerminalAuthResult = (dg14Infos?.terminalAuthInfos.isEmpty == false)
                                ? (self.eacCredentials == nil ? .noCredentials : .notPerformed)
                                : .notSupported
                            runPAAndAA(dgMap, caResult, taResult)
                        }
                    }
                }
            }
        }
    }

    private func readOptionalDataGroups(
        tag: NFCISO7816Tag,
        queue: [(num: Int, fileId: [UInt8])],
        useSecure: Bool,
        accumulated: [Int: [UInt8]],
        completion: @escaping ([Int: [UInt8]]) -> Void
    ) {
        guard let next = queue.first else {
            completion(accumulated)
            return
        }
        let rest = Array(queue.dropFirst())
        readPassportFile(tag: tag, fileId: next.fileId, useSecure: useSecure) { [weak self] bytes in
            var updated = accumulated
            if let bytes = bytes {
                updated[next.num] = bytes
            }
            self?.readOptionalDataGroups(tag: tag, queue: rest, useSecure: useSecure, accumulated: updated, completion: completion)
        }
    }

    private func performActiveAuthentication(
        tag: NFCISO7816Tag,
        dg15Key: ActiveAuthenticator.DG15PublicKey,
        useSecure: Bool,
        completion: @escaping (ActiveAuthResult) -> Void
    ) {
        var challenge = [UInt8](repeating: 0, count: 8)
        _ = SecRandomCopyBytes(kSecRandomDefault, challenge.count, &challenge)

        let cmd = APDUCommand(cla: 0x00, ins: 0x88, p1: 0x00, p2: 0x00, data: challenge, le: 256)
        let transport: (NFCISO7816Tag, APDUCommand, @escaping (APDUResponse, Error?) -> Void) -> Void =
            useSecure ? sendSecureAPDU : sendPlainAPDU

        transport(tag, cmd) { response, error in
            guard error == nil, response.isSuccess, !response.data.isEmpty else {
                completion(ActiveAuthResult(status: .failed(String(format: "INTERNAL AUTHENTICATE failed (SW=%04X).", response.sw))))
                return
            }
            let result = ActiveAuthenticator.verify(dg15Key: dg15Key, challenge: challenge, signature: response.data)
            completion(result)
        }
    }

    private func finishWithData(
        dg1: [UInt8],
        dg2: [UInt8],
        availableDGs: [Int],
        readDGs: [Int],
        passiveAuth: PassiveAuthResult,
        activeAuth: ActiveAuthResult,
        chipAuth: ChipAuthResult,
        terminalAuth: TerminalAuthResult,
        session: NFCTagReaderSession
    ) {
        let nodes = ASN1Parser.parse(bytes: dg1)
        guard let mrzNode = ASN1Parser.findNode(tag: 0x5F1F, in: nodes),
              let mrzString = String(bytes: mrzNode.value, encoding: .utf8) else {
            session.invalidate(errorMessage: "DG1 parsed successfully, but MRZ template was missing.")
            self.onError?(.parsingError)
            return
        }

        let chars = Array(mrzString)
        var mrzLines: [String] = []
        if chars.count >= 88 && chars.count % 44 == 0 {
            mrzLines = [String(chars[0..<44]), String(chars[44..<88])]
        } else if chars.count >= 90 && chars.count % 30 == 0 {
            mrzLines = [String(chars[0..<30]), String(chars[30..<60]), String(chars[60..<90])]
        } else if chars.count >= 72 && chars.count % 36 == 0 {
            mrzLines = [String(chars[0..<36]), String(chars[36..<72])]
        } else if let mrz = self.mrz {
            mrzLines = mrz.rawString.components(separatedBy: "\n")
        }

        guard let finalMRZ = MRZParser.parse(lines: mrzLines) ?? self.mrz else {
            session.invalidate(errorMessage: "Failed to parse MRZ details.")
            self.onError?(.parsingError)
            return
        }

        let dg2Nodes = ASN1Parser.parse(bytes: dg2)
        var faceImage: UIImage?
        if let biometricNode = ASN1Parser.findNode(tag: 0x5F2E, in: dg2Nodes),
           let imageBytes = ASN1Parser.extractJPEGBytes(from: biometricNode.value) {
            faceImage = UIImage(data: Data(imageBytes))
        }
        if faceImage == nil, let imageBytes = ASN1Parser.extractJPEGBytes(from: dg2) {
            faceImage = UIImage(data: Data(imageBytes))
        }

        let document = DocumentData(
            documentType: finalMRZ.documentType,
            documentNumber: finalMRZ.documentNumber,
            issuingCountry: finalMRZ.issuingCountry,
            expiryDate: finalMRZ.expiryDate,
            lastName: finalMRZ.lastName,
            firstName: finalMRZ.firstName,
            nationality: finalMRZ.nationality,
            dateOfBirth: finalMRZ.birthDate,
            gender: finalMRZ.gender,
            personalNumber: finalMRZ.personalNumber,
            faceImage: faceImage,
            isBACAuthenticated: isChipAuthenticated,
            isPassiveAuthenticated: passiveAuth.status.isVerified,
            authProtocolUsed: authProtocolUsed,
            isMRZValid: finalMRZ.isValid,
            mrzCheckDigitDetails: finalMRZ.checkDigitResults,
            passiveAuthResult: passiveAuth,
            activeAuthResult: activeAuth,
            chipAuthResult: chipAuth,
            terminalAuthResult: terminalAuth,
            availableDataGroups: availableDGs,
            readDataGroups: readDGs
        )

        session.alertMessage = "Read complete!"
        session.invalidate()

        DispatchQueue.main.async { [weak self] in
            self?.onCompletion?(document)
        }
    }

    // MARK: - File Reader

    private func readPassportFile(tag: NFCISO7816Tag, fileId: [UInt8], useSecure: Bool, completion: @escaping ([UInt8]?) -> Void) {
        let selectCmd = APDUCommand(cla: 0x00, ins: 0xA4, p1: 0x02, p2: 0x0C, data: fileId)
        let transport: (NFCISO7816Tag, APDUCommand, @escaping (APDUResponse, Error?) -> Void) -> Void =
            useSecure ? sendSecureAPDU : sendPlainAPDU

        transport(tag, selectCmd) { [weak self] response, error in
            guard let self = self, error == nil, response.isSuccess else {
                completion(nil)
                return
            }

            let readHeaderCmd = APDUCommand(cla: 0x00, ins: 0xB0, p1: 0x00, p2: 0x00, le: 4)
            transport(tag, readHeaderCmd) { response, error in
                guard error == nil, response.isSuccess, response.data.count >= 2,
                      let totalSize = self.parseFileSize(headerBytes: response.data) else {
                    completion(nil)
                    return
                }
                self.readBinaryChunks(tag: tag, totalSize: totalSize, currentOffset: 0, accumulated: [], useSecure: useSecure, completion: completion)
            }
        }
    }

    private func readBinaryChunks(
        tag: NFCISO7816Tag,
        totalSize: Int,
        currentOffset: Int,
        accumulated: [UInt8],
        useSecure: Bool,
        completion: @escaping ([UInt8]?) -> Void
    ) {
        if currentOffset >= totalSize {
            completion(accumulated)
            return
        }

        let remaining = totalSize - currentOffset
        let chunkSize = min(remaining, 220)
        let p1 = UInt8((currentOffset >> 8) & 0xFF)
        let p2 = UInt8(currentOffset & 0xFF)
        let readCmd = APDUCommand(cla: 0x00, ins: 0xB0, p1: p1, p2: p2, le: chunkSize)
        let transport: (NFCISO7816Tag, APDUCommand, @escaping (APDUResponse, Error?) -> Void) -> Void =
            useSecure ? sendSecureAPDU : sendPlainAPDU

        transport(tag, readCmd) { [weak self] response, error in
            guard let self = self, error == nil, response.isSuccess else {
                completion(nil)
                return
            }

            var newBytes = accumulated
            newBytes.append(contentsOf: response.data)

            if totalSize > 1000 {
                let progressVal = min(1.0, Double(currentOffset + chunkSize) / Double(totalSize))
                let pct = Int(progressVal * 100)
                self.updateProgress("Downloading photo (\(pct)%)...", progress: 0.55 + (progressVal * 0.25))
            }

            self.readBinaryChunks(tag: tag, totalSize: totalSize, currentOffset: currentOffset + chunkSize, accumulated: newBytes, useSecure: useSecure, completion: completion)
        }
    }

    private func parseFileSize(headerBytes: [UInt8]) -> Int? {
        guard headerBytes.count >= 2 else { return nil }
        let lenByte = headerBytes[1]
        if (lenByte & 0x80) == 0 {
            return 2 + Int(lenByte)
        }
        let numBytes = Int(lenByte & 0x7F)
        guard numBytes >= 1, numBytes <= 3, headerBytes.count >= 2 + numBytes else { return nil }
        var len = 0
        for i in 0..<numBytes {
            len = (len << 8) | Int(headerBytes[2 + i])
        }
        return 2 + numBytes + len
    }

    private static func dataGroupNumber(forTag tag: UInt8) -> Int? {
        switch tag {
        case 0x61: return 1
        case 0x75: return 2
        case 0x63: return 3
        case 0x76: return 4
        case 0x65: return 5
        case 0x66: return 6
        case 0x67: return 7
        case 0x68: return 8
        case 0x69: return 9
        case 0x6A: return 10
        case 0x6B: return 11
        case 0x6C: return 12
        case 0x6D: return 13
        case 0x6E: return 14
        case 0x6F: return 15
        case 0x70: return 16
        default: return nil
        }
    }

    // MARK: - APDU Helpers

    private func sendPlainAPDU(tag: NFCISO7816Tag, command: APDUCommand, completion: @escaping (APDUResponse, Error?) -> Void) {
        let nfcAPDU = NFCISO7816APDU(
            instructionClass: command.cla,
            instructionCode: command.ins,
            p1Parameter: command.p1,
            p2Parameter: command.p2,
            data: Data(command.data),
            expectedResponseLength: command.le ?? -1
        )
        tag.sendCommand(apdu: nfcAPDU) { data, sw1, sw2, error in
            completion(APDUResponse(data: Array(data), sw1: sw1, sw2: sw2), error)
        }
    }

    private func sendSecureAPDU(tag: NFCISO7816Tag, command: APDUCommand, completion: @escaping (APDUResponse, Error?) -> Void) {
        guard let channel = secureChannel, let wrapped = channel.wrapCommand(command) else {
            completion(APDUResponse(data: [], sw1: 0, sw2: 0), PassportReaderError.secureMessagingError)
            return
        }

        let nfcAPDU = NFCISO7816APDU(
            instructionClass: wrapped.cla,
            instructionCode: wrapped.ins,
            p1Parameter: wrapped.p1,
            p2Parameter: wrapped.p2,
            data: Data(wrapped.data),
            expectedResponseLength: wrapped.le ?? 256
        )

        tag.sendCommand(apdu: nfcAPDU) { data, sw1, sw2, error in
            if let error = error {
                completion(APDUResponse(data: [], sw1: sw1, sw2: sw2), error)
                return
            }
            guard let unwrapped = channel.unwrapResponse(data: Array(data), sw1: sw1, sw2: sw2) else {
                completion(APDUResponse(data: [], sw1: sw1, sw2: sw2), PassportReaderError.secureMessagingError)
                return
            }
            completion(unwrapped, nil)
        }
    }

    private func updateProgress(_ message: String, progress: Double) {
        DispatchQueue.main.async { [weak self] in
            self?.session?.alertMessage = "\(message)\n\n"
            self?.onProgress?(message, progress)
        }
    }
}
