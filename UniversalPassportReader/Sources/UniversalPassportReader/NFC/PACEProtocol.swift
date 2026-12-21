import Foundation

public enum PACEPasswordType: UInt8 {
    case mrz = 0x01
    case can = 0x02
    case pin = 0x03
    case puk = 0x04
}

public enum PACEError: Error, LocalizedError {
    case unsupportedParameters
    case keyDerivationFailed
    case apduFailed(String)
    case invalidResponse(String)
    case tokenMismatch

    public var errorDescription: String? {
        switch self {
        case .unsupportedParameters: return "Chip PACE parameters are not supported."
        case .keyDerivationFailed: return "Failed to derive PACE encryption keys."
        case .apduFailed(let msg): return "PACE command failed: \(msg)."
        case .invalidResponse(let msg): return "Invalid PACE response: \(msg)."
        case .tokenMismatch: return "PACE mutual authentication token mismatch."
        }
    }
}

public enum PACEProtocol {

    /// Builds the PACE K_pi password key from MRZ_information or raw CAN/PIN/PUK bytes.
    public static func derivePasswordKey(
        passwordBytes: [UInt8],
        passwordType: PACEPasswordType,
        cipher: SecureMessagingCipher
    ) -> [UInt8] {
        // ICAO Doc 9303 Part 11 §4.4.2 & §9.7.1:
        // For MRZ, K = SHA-1(MRZ_information) (full 20 bytes).
        // For CAN/PIN/PUK, K = ISO 8859-1 / ASCII bytes directly.
        let seed: [UInt8]
        if passwordType == .mrz {
            seed = PassportCrypto.sha1(passwordBytes)
        } else {
            seed = passwordBytes
        }
        return PassportCrypto.deriveKDFKey(
            seed: seed,
            counter: 3, // c = 3 for K_pi
            useSHA256: cipher.usesSHA256,
            keyLength: cipher.keyLength,
            applyDESParity: cipher == .tripleDES
        )
    }

    public static func decryptNonce(
        encryptedNonce: [UInt8],
        kPi: [UInt8],
        cipher: SecureMessagingCipher
    ) -> [UInt8]? {
        let zeroIV = [UInt8](repeating: 0, count: cipher.blockSize)
        switch cipher {
        case .tripleDES:
            return PassportCrypto.decrypt3DESCBC(key: kPi, iv: zeroIV, data: encryptedNonce)
        case .aes128, .aes192, .aes256:
            return PassportCrypto.decryptAESCBC(key: kPi, iv: zeroIV, data: encryptedNonce)
        }
    }

    public static func computeAuthToken(
        oid: String,
        peerPublicKey: [UInt8],
        agreement: PACEKeyAgreement,
        kMac: [UInt8],
        cipher: SecureMessagingCipher
    ) -> [UInt8]? {
        guard let oidBytes = ASN1Parser.encodeOID(oid) else { return nil }
        let oidTLV = ASN1Parser.encodeTLV(tag: [0x06], value: oidBytes)
        let pkTag: [UInt8] = (agreement == .ecdh) ? [0x86] : [0x84]
        let pkTLV = ASN1Parser.encodeTLV(tag: pkTag, value: peerPublicKey)
        let inputObject = ASN1Parser.encodeTLV(tag: [0x7F, 0x49], value: oidTLV + pkTLV)

        switch cipher {
        case .tripleDES:
            return PassportCrypto.mac3(inputObject, key: kMac)
        case .aes128, .aes192, .aes256:
            let cmac = PassportCrypto.aesCMAC(inputObject, key: kMac)
            return Array(cmac[0..<8])
        }
    }

    public static func perform(
        paceInfo: PACEInfo,
        passwordBytes: [UInt8],
        passwordType: PACEPasswordType,
        sendAPDU: @escaping (APDUCommand, @escaping (APDUResponse, Error?) -> Void) -> Void,
        completion: @escaping (Result<SecureMessagingChannel, PACEError>) -> Void
    ) {
        guard paceInfo.isSupported,
              let paramId = paceInfo.parameterId,
              let oidBytes = ASN1Parser.encodeOID(paceInfo.oid) else {
            completion(.failure(.unsupportedParameters))
            return
        }

        let kPi = derivePasswordKey(passwordBytes: passwordBytes, passwordType: passwordType, cipher: paceInfo.cipher)

        // Step 1: MSE:Set AT (CLA=00, INS=22, P1=C1, P2=A4)
        let oidTLV = ASN1Parser.encodeTLV(tag: [0x80], value: oidBytes)
        let pwdRefTLV = ASN1Parser.encodeTLV(tag: [0x83], value: [passwordType.rawValue])
        let paramIdTLV = ASN1Parser.encodeTLV(tag: [0x84], value: [UInt8(paramId)])
        let mseData = oidTLV + pwdRefTLV + paramIdTLV
        let mseCmd = APDUCommand(cla: 0x00, ins: 0x22, p1: 0xC1, p2: 0xA4, data: mseData)

        sendAPDU(mseCmd) { response, error in
            guard error == nil, response.isSuccess else {
                completion(.failure(.apduFailed(String(format: "MSE:Set AT SW=%04X", response.sw))))
                return
            }

            // Step 2: Request encrypted nonce (GA 1)
            let ga1 = APDUCommand(cla: 0x10, ins: 0x86, p1: 0x00, p2: 0x00, data: [0x7C, 0x00], le: 256)
            sendAPDU(ga1) { response, error in
                guard error == nil, response.isSuccess else {
                    completion(.failure(.apduFailed(String(format: "GA1 SW=%04X", response.sw))))
                    return
                }
                guard let dynAuth1 = ASN1Parser.parse(bytes: response.data).first(where: { $0.tagValue == 0x7C }),
                      let encNonceNode = ASN1Parser.findDirectChild(tag: 0x80, in: dynAuth1),
                      let nonceS = decryptNonce(encryptedNonce: encNonceNode.value, kPi: kPi, cipher: paceInfo.cipher) else {
                    completion(.failure(.invalidResponse("missing or undecryptable nonce")))
                    return
                }

                // Step 3: Map nonce (GA 2)
                let mapPair: (priv: [UInt8], pubKey: [UInt8])?
                switch paceInfo.agreement {
                case .ecdh:
                    mapPair = PassportCrypto.ecdhGenerateKeypair(curveId: paramId).map { ($0.priv, $0.pubUncompressed) }
                case .dh:
                    mapPair = PassportCrypto.dhGenerateKeypair(groupId: paramId)
                }
                guard let (skMap, pkPCDMap) = mapPair else {
                    completion(.failure(.unsupportedParameters))
                    return
                }

                let ga2Payload = ASN1Parser.encodeTLV(tag: [0x7C], value: ASN1Parser.encodeTLV(tag: [0x81], value: pkPCDMap))
                let ga2 = APDUCommand(cla: 0x10, ins: 0x86, p1: 0x00, p2: 0x00, data: ga2Payload, le: 256)
                sendAPDU(ga2) { response, error in
                    guard error == nil, response.isSuccess else {
                        completion(.failure(.apduFailed(String(format: "GA2 SW=%04X", response.sw))))
                        return
                    }
                    guard let dynAuth2 = ASN1Parser.parse(bytes: response.data).first(where: { $0.tagValue == 0x7C }),
                          let pkPICCMapNode = ASN1Parser.findDirectChild(tag: 0x82, in: dynAuth2) else {
                        completion(.failure(.invalidResponse("missing PICC mapping public key")))
                        return
                    }

                    // Step 4: Ephemeral key agreement on mapped generator G' (GA 3)
                    let ephPair: (skEph: [UInt8], pkPCDEph: [UInt8])?
                    switch paceInfo.agreement {
                    case .ecdh:
                        ephPair = PassportCrypto.paceECDHGMStep2(
                            curveId: paramId,
                            nonceS: nonceS,
                            skMap: skMap,
                            pkPICCMap: pkPICCMapNode.value
                        )
                    case .dh:
                        ephPair = PassportCrypto.paceDHGMStep2(
                            groupId: paramId,
                            nonceS: nonceS,
                            skMap: skMap,
                            pkPICCMap: pkPICCMapNode.value
                        )
                    }
                    guard let (skEph, pkPCDEph) = ephPair else {
                        completion(.failure(.invalidResponse("failed to map generator")))
                        return
                    }

                    let ga3Payload = ASN1Parser.encodeTLV(tag: [0x7C], value: ASN1Parser.encodeTLV(tag: [0x83], value: pkPCDEph))
                    let ga3 = APDUCommand(cla: 0x10, ins: 0x86, p1: 0x00, p2: 0x00, data: ga3Payload, le: 256)
                    sendAPDU(ga3) { response, error in
                        guard error == nil, response.isSuccess else {
                            completion(.failure(.apduFailed(String(format: "GA3 SW=%04X", response.sw))))
                            return
                        }
                        guard let dynAuth3 = ASN1Parser.parse(bytes: response.data).first(where: { $0.tagValue == 0x7C }),
                              let pkPICCEphNode = ASN1Parser.findDirectChild(tag: 0x84, in: dynAuth3) else {
                            completion(.failure(.invalidResponse("missing PICC ephemeral public key")))
                            return
                        }

                        // Compute shared secret K
                        let sharedSecretOpt: [UInt8]?
                        switch paceInfo.agreement {
                        case .ecdh:
                            sharedSecretOpt = PassportCrypto.paceECDHComputeSecret(
                                curveId: paramId,
                                skEph: skEph,
                                pkPICCEph: pkPICCEphNode.value
                            )
                        case .dh:
                            sharedSecretOpt = PassportCrypto.paceDHComputeSecret(
                                groupId: paramId,
                                skEph: skEph,
                                pkPICCEph: pkPICCEphNode.value
                            )
                        }
                        guard let sharedSecret = sharedSecretOpt else {
                            completion(.failure(.keyDerivationFailed))
                            return
                        }

                        let kEnc = PassportCrypto.deriveKDFKey(
                            seed: sharedSecret,
                            counter: 1,
                            useSHA256: paceInfo.cipher.usesSHA256,
                            keyLength: paceInfo.cipher.keyLength,
                            applyDESParity: paceInfo.cipher == .tripleDES
                        )
                        let kMac = PassportCrypto.deriveKDFKey(
                            seed: sharedSecret,
                            counter: 2,
                            useSHA256: paceInfo.cipher.usesSHA256,
                            keyLength: paceInfo.cipher.keyLength,
                            applyDESParity: paceInfo.cipher == .tripleDES
                        )

                        // Step 5: Mutual Authentication Token exchange (GA 4)
                        guard let tokenPCD = computeAuthToken(
                            oid: paceInfo.oid,
                            peerPublicKey: pkPICCEphNode.value,
                            agreement: paceInfo.agreement,
                            kMac: kMac,
                            cipher: paceInfo.cipher
                        ) else {
                            completion(.failure(.keyDerivationFailed))
                            return
                        }

                        let ga4Payload = ASN1Parser.encodeTLV(tag: [0x7C], value: ASN1Parser.encodeTLV(tag: [0x85], value: tokenPCD))
                        let ga4 = APDUCommand(cla: 0x00, ins: 0x86, p1: 0x00, p2: 0x00, data: ga4Payload, le: 256)
                        sendAPDU(ga4) { response, error in
                            guard error == nil, response.isSuccess else {
                                completion(.failure(.apduFailed(String(format: "GA4 SW=%04X", response.sw))))
                                return
                            }
                            guard let dynAuth4 = ASN1Parser.parse(bytes: response.data).first(where: { $0.tagValue == 0x7C }),
                                  let tokenPICCNode = ASN1Parser.findDirectChild(tag: 0x86, in: dynAuth4),
                                  let expectedPICCToken = computeAuthToken(
                                    oid: paceInfo.oid,
                                    peerPublicKey: pkPCDEph,
                                    agreement: paceInfo.agreement,
                                    kMac: kMac,
                                    cipher: paceInfo.cipher
                                  ) else {
                                completion(.failure(.invalidResponse("missing PICC authentication token")))
                                return
                            }

                            guard tokenPICCNode.value == expectedPICCToken else {
                                completion(.failure(.tokenMismatch))
                                return
                            }

                            let initialSSC = [UInt8](repeating: 0, count: paceInfo.cipher.blockSize)
                            let channel = SecureMessagingChannel(
                                cipher: paceInfo.cipher,
                                kEnc: kEnc,
                                kMac: kMac,
                                ssc: initialSSC
                            )
                            completion(.success(channel))
                        }
                    }
                }
            }
        }
    }
}
