import Foundation

public final class SecureMessagingChannel {
    public let cipher: SecureMessagingCipher
    public let kEnc: [UInt8]
    public let kMac: [UInt8]
    public private(set) var ssc: [UInt8]

    public init(cipher: SecureMessagingCipher, kEnc: [UInt8], kMac: [UInt8], ssc: [UInt8]) {
        self.cipher = cipher
        self.kEnc = kEnc
        self.kMac = kMac
        self.ssc = ssc
    }

    public func incrementSSC() {
        for i in (0..<ssc.count).reversed() {
            if ssc[i] == 0xFF {
                ssc[i] = 0x00
            } else {
                ssc[i] += 1
                break
            }
        }
    }

    public func computeIV() -> [UInt8]? {
        switch cipher {
        case .tripleDES:
            return PassportCrypto.encrypt3DESECB(key: kEnc, data: ssc)
        case .aes128, .aes192, .aes256:
            return PassportCrypto.encryptAESECB(key: kEnc, data: ssc)
        }
    }

    public func computeMAC(data: [UInt8]) -> [UInt8] {
        switch cipher {
        case .tripleDES:
            return PassportCrypto.mac3(data, key: kMac)
        case .aes128, .aes192, .aes256:
            // ICAO Doc 9303 Part 11 §9.8.6.2: AES-CMAC truncated to first 8 bytes
            let full = PassportCrypto.aesCMAC(data, key: kMac)
            return Array(full[0..<8])
        }
    }

    private func encryptCBC(iv: [UInt8], paddedData: [UInt8]) -> [UInt8]? {
        switch cipher {
        case .tripleDES:
            return PassportCrypto.encrypt3DESCBC(key: kEnc, iv: iv, data: paddedData)
        case .aes128, .aes192, .aes256:
            return PassportCrypto.encryptAESCBC(key: kEnc, iv: iv, data: paddedData)
        }
    }

    private func decryptCBC(iv: [UInt8], encryptedData: [UInt8]) -> [UInt8]? {
        switch cipher {
        case .tripleDES:
            return PassportCrypto.decrypt3DESCBC(key: kEnc, iv: iv, data: encryptedData)
        case .aes128, .aes192, .aes256:
            return PassportCrypto.decryptAESCBC(key: kEnc, iv: iv, data: encryptedData)
        }
    }

    public func wrapCommand(_ command: APDUCommand) -> APDUCommand? {
        incrementSSC()

        let blockSize = cipher.blockSize
        var do87: [UInt8] = []
        if !command.data.isEmpty {
            let padded = PassportCrypto.padISO9797(command.data, blockSize: blockSize)
            guard let iv = computeIV(),
                  let encrypted = encryptCBC(iv: iv, paddedData: padded) else {
                return nil
            }
            let val = [0x01] + encrypted
            do87 = ASN1Parser.encodeTLV(tag: [0x87], value: val)
        }

        var do97: [UInt8] = []
        if let le = command.le {
            let val = encodeLe(le)
            do97 = ASN1Parser.encodeTLV(tag: [0x97], value: val)
        }

        let smCla = command.cla | 0x0C
        let header = [smCla, command.ins, command.p1, command.p2]
        let paddedHeader = PassportCrypto.padISO9797(header, blockSize: blockSize)

        let macInput = ssc + paddedHeader + do87 + do97
        let mac = computeMAC(data: macInput)
        let do8E = [0x8E, 0x08] + mac

        let finalData = do87 + do97 + do8E
        return APDUCommand(cla: smCla, ins: command.ins, p1: command.p1, p2: command.p2, data: finalData, le: 256)
    }

    public func unwrapResponse(data: [UInt8], sw1: UInt8, sw2: UInt8) -> APDUResponse? {
        incrementSSC()

        let nodes = ASN1Parser.parse(bytes: data)
        guard let macNode = nodes.first(where: { $0.tagValue == 0x8E }) else {
            return nil
        }

        let node87 = nodes.first(where: { $0.tagValue == 0x87 })
        let node99 = nodes.first(where: { $0.tagValue == 0x99 })

        var macTarget = ssc
        if let n87 = node87 {
            macTarget.append(contentsOf: n87.rawBytes)
        }
        if let n99 = node99 {
            macTarget.append(contentsOf: n99.rawBytes)
        }

        let expectedMac = computeMAC(data: macTarget)
        guard macNode.value == expectedMac else {
            return nil
        }

        var respSw1 = sw1
        var respSw2 = sw2
        if let n99 = node99, n99.value.count == 2 {
            respSw1 = n99.value[0]
            respSw2 = n99.value[1]
        }

        var decryptedData: [UInt8] = []
        if let n87 = node87 {
            guard n87.value.count >= 2 else {
                return nil
            }
            let encryptedData = Array(n87.value[1..<n87.value.count])
            guard let iv = computeIV(),
                  let decrypted = decryptCBC(iv: iv, encryptedData: encryptedData) else {
                return nil
            }
            decryptedData = PassportCrypto.unpadISO9797(decrypted)
        }

        return APDUResponse(data: decryptedData, sw1: respSw1, sw2: respSw2)
    }

    private func encodeLe(_ le: Int) -> [UInt8] {
        if le == 256 {
            return [0x00]
        } else if le < 256 {
            return [UInt8(le)]
        } else {
            return [UInt8((le >> 8) & 0xFF), UInt8(le & 0xFF)]
        }
    }
}
