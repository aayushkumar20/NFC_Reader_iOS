import Foundation
import CommonCrypto
#if canImport(UniversalPassportReaderCore)
import UniversalPassportReaderCore
#endif

public struct PassportCrypto {

    // MARK: - Hashing

    public static func sha1(_ data: [UInt8]) -> [UInt8] {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        _ = CC_SHA1(data, CC_LONG(data.count), &hash)
        return hash
    }

    public static func sha256(_ data: [UInt8]) -> [UInt8] {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        _ = CC_SHA256(data, CC_LONG(data.count), &hash)
        return hash
    }

    public static func sha384(_ data: [UInt8]) -> [UInt8] {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA384_DIGEST_LENGTH))
        _ = CC_SHA384(data, CC_LONG(data.count), &hash)
        return hash
    }

    public static func sha512(_ data: [UInt8]) -> [UInt8] {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA512_DIGEST_LENGTH))
        _ = CC_SHA512(data, CC_LONG(data.count), &hash)
        return hash
    }

    // MARK: - Padding & Formatting

    public static func padISO9797(_ data: [UInt8], blockSize: Int = 8) -> [UInt8] {
        var padded = data
        padded.append(0x80)
        while padded.count % blockSize != 0 {
            padded.append(0x00)
        }
        return padded
    }

    public static func unpadISO9797(_ data: [UInt8]) -> [UInt8] {
        guard !data.isEmpty else { return data }
        var index = data.count - 1
        while index >= 0 {
            if data[index] == 0x80 {
                return Array(data[0..<index])
            } else if data[index] == 0x00 {
                index -= 1
            } else {
                break
            }
        }
        return data
    }

    public static func padMRZString(_ input: String, length: Int) -> String {
        var str = input.uppercased().replacingOccurrences(of: " ", with: "<")
        if str.count > length {
            str = String(str.prefix(length))
        } else {
            str = str.padding(toLength: length, withPad: "<", startingAt: 0)
        }
        return str
    }

    // MARK: - Bridged C++ Core Cryptography Calls

    public static func mrzCheckDigit(_ input: String) -> String {
        var outDigit = [CChar](repeating: 0, count: 16)
        core_mrz_check_digit(input, &outDigit)
        return String(cString: outDigit)
    }

    public static func buildMRZInfo(docNumber: String, dob: String, doe: String) -> String {
        var out = [CChar](repeating: 0, count: 64)
        core_build_mrz_info(docNumber, dob, doe, &out)
        return String(cString: out)
    }

    public static func adjustDESParity(_ key: [UInt8]) -> [UInt8] {
        var copy = key
        core_adjust_des_parity(&copy, Int32(copy.count))
        return copy
    }

    public static func deriveKDFKey(seed: [UInt8], counter: UInt32, useSHA256: Bool, keyLength: Int, applyDESParity: Bool) -> [UInt8] {
        var outKey = [UInt8](repeating: 0, count: max(keyLength, 32))
        let produced = core_derive_kdf_key(
            seed,
            Int32(seed.count),
            counter,
            useSHA256,
            Int32(keyLength),
            applyDESParity,
            &outKey
        )
        return Array(outKey[0..<Int(produced)])
    }

    public static func mac3(_ data: [UInt8], key: [UInt8]) -> [UInt8] {
        var mac = [UInt8](repeating: 0, count: 8)
        core_compute_retail_mac(data, Int32(data.count), key, Int32(key.count), &mac)
        return mac
    }

    public static func aesCMAC(_ data: [UInt8], key: [UInt8]) -> [UInt8] {
        var mac = [UInt8](repeating: 0, count: 16)
        core_compute_aes_cmac(data, Int32(data.count), key, Int32(key.count), &mac)
        return mac
    }

    public static func encrypt3DESCBC(key: [UInt8], iv: [UInt8], data: [UInt8]) -> [UInt8]? {
        var outLen: Int32 = 0
        var outData = [UInt8](repeating: 0, count: data.count + 32)
        let ok = core_encrypt_3des_cbc(key, Int32(key.count), iv, Int32(iv.count), data, Int32(data.count), &outData, &outLen)
        guard ok else { return nil }
        return Array(outData[0..<Int(outLen)])
    }

    public static func decrypt3DESCBC(key: [UInt8], iv: [UInt8], data: [UInt8]) -> [UInt8]? {
        var outLen: Int32 = 0
        var outData = [UInt8](repeating: 0, count: data.count + 32)
        let ok = core_decrypt_3des_cbc(key, Int32(key.count), iv, Int32(iv.count), data, Int32(data.count), &outData, &outLen)
        guard ok else { return nil }
        return Array(outData[0..<Int(outLen)])
    }

    public static func encrypt3DESECB(key: [UInt8], data: [UInt8]) -> [UInt8]? {
        var outLen: Int32 = 0
        var outData = [UInt8](repeating: 0, count: data.count + 32)
        let ok = core_encrypt_3des_ecb(key, Int32(key.count), data, Int32(data.count), &outData, &outLen)
        guard ok else { return nil }
        return Array(outData[0..<Int(outLen)])
    }

    public static func encryptAESCBC(key: [UInt8], iv: [UInt8], data: [UInt8]) -> [UInt8]? {
        var outLen: Int32 = 0
        var outData = [UInt8](repeating: 0, count: data.count + 32)
        let ok = core_encrypt_aes_cbc(key, Int32(key.count), iv, Int32(iv.count), data, Int32(data.count), &outData, &outLen)
        guard ok else { return nil }
        return Array(outData[0..<Int(outLen)])
    }

    public static func decryptAESCBC(key: [UInt8], iv: [UInt8], data: [UInt8]) -> [UInt8]? {
        var outLen: Int32 = 0
        var outData = [UInt8](repeating: 0, count: data.count + 32)
        let ok = core_decrypt_aes_cbc(key, Int32(key.count), iv, Int32(iv.count), data, Int32(data.count), &outData, &outLen)
        guard ok else { return nil }
        return Array(outData[0..<Int(outLen)])
    }

    public static func encryptAESECB(key: [UInt8], data: [UInt8]) -> [UInt8]? {
        var outLen: Int32 = 0
        var outData = [UInt8](repeating: 0, count: data.count + 32)
        let ok = core_encrypt_aes_ecb(key, Int32(key.count), data, Int32(data.count), &outData, &outLen)
        guard ok else { return nil }
        return Array(outData[0..<Int(outLen)])
    }

    public static func decryptAESECB(key: [UInt8], data: [UInt8]) -> [UInt8]? {
        var outLen: Int32 = 0
        var outData = [UInt8](repeating: 0, count: data.count + 32)
        let ok = core_decrypt_aes_ecb(key, Int32(key.count), data, Int32(data.count), &outData, &outLen)
        guard ok else { return nil }
        return Array(outData[0..<Int(outLen)])
    }

    public static func deriveBACKeys(docNumber: String, dob: String, doe: String) -> (encKey: [UInt8], macKey: [UInt8]) {
        var enc = [UInt8](repeating: 0, count: 16)
        var mac = [UInt8](repeating: 0, count: 16)
        core_derive_bac_keys(docNumber, dob, doe, &enc, &mac)
        return (enc, mac)
    }

    public static func computeSSC(piccNonce: [UInt8], ifdNonce: [UInt8]) -> [UInt8] {
        let piccSuffix = Array(piccNonce.suffix(4))
        let ifdSuffix = Array(ifdNonce.suffix(4))
        return piccSuffix + ifdSuffix
    }

    // MARK: - ECDH / DH / PACE-GM / Active Authentication Bridges

    public static func ecFieldBytes(curveId: Int) -> Int {
        return Int(core_ec_field_bytes(Int32(curveId)))
    }

    public static func verifyCurveParameters(curveId: Int) -> Bool {
        return core_ec_verify_curve_params(Int32(curveId))
    }

    public static func matchCurveId(p: [UInt8], n: [UInt8]) -> Int? {
        let matched = Int(core_ec_match_curve_id(p, Int32(p.count), n, Int32(n.count)))
        return matched > 0 ? matched : nil
    }

    public static func ecdhGenerateKeypair(curveId: Int) -> (priv: [UInt8], pubUncompressed: [UInt8])? {
        var priv = [UInt8](repeating: 0, count: 128)
        var pub = [UInt8](repeating: 0, count: 256)
        var privLen: Int32 = 0
        var pubLen: Int32 = 0
        guard core_ecdh_generate_keypair(Int32(curveId), &priv, &privLen, &pub, &pubLen) else { return nil }
        return (Array(priv[0..<Int(privLen)]), Array(pub[0..<Int(pubLen)]))
    }

    public static func paceECDHGMStep2(
        curveId: Int,
        nonceS: [UInt8],
        skMap: [UInt8],
        pkPICCMap: [UInt8]
    ) -> (skEph: [UInt8], pkPCDEph: [UInt8])? {
        var skEph = [UInt8](repeating: 0, count: 128)
        var pkEph = [UInt8](repeating: 0, count: 256)
        var skLen: Int32 = 0
        var pkLen: Int32 = 0
        let ok = core_pace_ecdh_gm_step2(
            Int32(curveId),
            nonceS, Int32(nonceS.count),
            skMap, Int32(skMap.count),
            pkPICCMap, Int32(pkPICCMap.count),
            &skEph, &skLen,
            &pkEph, &pkLen
        )
        guard ok else { return nil }
        return (Array(skEph[0..<Int(skLen)]), Array(pkEph[0..<Int(pkLen)]))
    }

    public static func paceECDHComputeSecret(
        curveId: Int,
        skEph: [UInt8],
        pkPICCEph: [UInt8]
    ) -> [UInt8]? {
        var secret = [UInt8](repeating: 0, count: 128)
        var secretLen: Int32 = 0
        let ok = core_pace_ecdh_compute_secret(
            Int32(curveId),
            skEph, Int32(skEph.count),
            pkPICCEph, Int32(pkPICCEph.count),
            &secret, &secretLen
        )
        guard ok else { return nil }
        return Array(secret[0..<Int(secretLen)])
    }

    public static func dhGenerateKeypair(groupId: Int) -> (priv: [UInt8], pubKey: [UInt8])? {
        var priv = [UInt8](repeating: 0, count: 128)
        var pub = [UInt8](repeating: 0, count: 512)
        var privLen: Int32 = 0
        var pubLen: Int32 = 0
        guard core_dh_generate_keypair(Int32(groupId), &priv, &privLen, &pub, &pubLen) else { return nil }
        return (Array(priv[0..<Int(privLen)]), Array(pub[0..<Int(pubLen)]))
    }

    public static func paceDHGMStep2(
        groupId: Int,
        nonceS: [UInt8],
        skMap: [UInt8],
        pkPICCMap: [UInt8]
    ) -> (skEph: [UInt8], pkPCDEph: [UInt8])? {
        var skEph = [UInt8](repeating: 0, count: 128)
        var pkEph = [UInt8](repeating: 0, count: 512)
        var skLen: Int32 = 0
        var pkLen: Int32 = 0
        let ok = core_pace_dh_gm_step2(
            Int32(groupId),
            nonceS, Int32(nonceS.count),
            skMap, Int32(skMap.count),
            pkPICCMap, Int32(pkPICCMap.count),
            &skEph, &skLen,
            &pkEph, &pkLen
        )
        guard ok else { return nil }
        return (Array(skEph[0..<Int(skLen)]), Array(pkEph[0..<Int(pkLen)]))
    }

    public static func paceDHComputeSecret(
        groupId: Int,
        skEph: [UInt8],
        pkPICCEph: [UInt8]
    ) -> [UInt8]? {
        var secret = [UInt8](repeating: 0, count: 512)
        var secretLen: Int32 = 0
        let ok = core_pace_dh_compute_secret(
            Int32(groupId),
            skEph, Int32(skEph.count),
            pkPICCEph, Int32(pkPICCEph.count),
            &secret, &secretLen
        )
        guard ok else { return nil }
        return Array(secret[0..<Int(secretLen)])
    }

    public static func modPow(base: [UInt8], exponent: [UInt8], modulus: [UInt8]) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: max(modulus.count, 512))
        var outLen: Int32 = 0
        let ok = core_mod_pow(
            base, Int32(base.count),
            exponent, Int32(exponent.count),
            modulus, Int32(modulus.count),
            &out, &outLen
        )
        guard ok else { return nil }
        return Array(out[0..<Int(outLen)])
    }

    public static func ecdsaVerifyDigest(
        curveId: Int,
        pubUncompressed: [UInt8],
        digest: [UInt8],
        sigR: [UInt8],
        sigS: [UInt8]
    ) -> Bool {
        return core_ecdsa_verify_digest(
            Int32(curveId),
            pubUncompressed, Int32(pubUncompressed.count),
            digest, Int32(digest.count),
            sigR, Int32(sigR.count),
            sigS, Int32(sigS.count)
        )
    }

    public static func hexToBytes(_ hex: String) -> [UInt8]? {
        let cleanHex = hex.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: " ", with: "")
        guard cleanHex.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        var index = cleanHex.startIndex
        while index < cleanHex.endIndex {
            let nextIndex = cleanHex.index(index, offsetBy: 2)
            let byteString = cleanHex[index..<nextIndex]
            guard let byte = UInt8(byteString, radix: 16) else { return nil }
            bytes.append(byte)
            index = nextIndex
        }
        return bytes
    }

    public static func bytesToHex(_ bytes: [UInt8]) -> String {
        return bytes.map { String(format: "%02X", $0) }.joined()
    }
}
