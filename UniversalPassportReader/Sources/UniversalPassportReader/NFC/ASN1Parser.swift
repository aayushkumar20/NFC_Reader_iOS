import Foundation

public struct TLVNode {
    public let tag: [UInt8]
    public let length: Int
    public let value: [UInt8]
    public let rawBytes: [UInt8]

    public init(tag: [UInt8], length: Int, value: [UInt8], rawBytes: [UInt8] = []) {
        self.tag = tag
        self.length = length
        self.value = value
        self.rawBytes = rawBytes.isEmpty ? (tag + ASN1Parser.encodeLength(length) + value) : rawBytes
    }

    public var tagValue: UInt32 {
        var val: UInt32 = 0
        for byte in tag {
            val = (val << 8) | UInt32(byte)
        }
        return val
    }

    public var isConstructed: Bool {
        return !tag.isEmpty && (tag[0] & 0x20) == 0x20
    }

    public var children: [TLVNode] {
        guard isConstructed else { return [] }
        return ASN1Parser.parse(bytes: value)
    }
}

public class ASN1Parser {

    public static func parse(bytes: [UInt8]) -> [TLVNode] {
        var nodes: [TLVNode] = []
        var index = 0

        while index < bytes.count {
            // Skip padding bytes (filler 0x00 or 0xFF)
            while index < bytes.count && (bytes[index] == 0x00 || bytes[index] == 0xFF) {
                index += 1
            }
            if index >= bytes.count { break }

            // Read Tag
            let nodeStart = index
            let firstTagByte = bytes[index]
            index += 1

            if (firstTagByte & 0x1F) == 0x1F {
                while index < bytes.count {
                    let nextByte = bytes[index]
                    index += 1
                    if (nextByte & 0x80) == 0 {
                        break
                    }
                }
            }
            let tag = Array(bytes[nodeStart..<index])

            // Read Length
            if index >= bytes.count { break }
            let firstLenByte = bytes[index]
            index += 1

            var length = 0
            if (firstLenByte & 0x80) == 0 {
                length = Int(firstLenByte)
            } else {
                let numLenBytes = Int(firstLenByte & 0x7F)
                if numLenBytes == 0 {
                    // Indefinite length (0x80) - scan to 0x00 0x00
                    let contentStart = index
                    var contentEnd = bytes.count
                    var depth = 0
                    var cursor = index
                    while cursor + 1 < bytes.count {
                        if bytes[cursor] == 0x00 && bytes[cursor + 1] == 0x00 {
                            if depth == 0 {
                                contentEnd = cursor
                                break
                            }
                            depth -= 1
                            cursor += 2
                            continue
                        }
                        if cursor + 1 < bytes.count && bytes[cursor] != 0x00 && bytes[cursor] != 0xFF {
                            // Step over nested definite TLV or detect nested indefinite
                            var tIdx = cursor
                            let fb = bytes[tIdx]
                            tIdx += 1
                            if (fb & 0x1F) == 0x1F {
                                while tIdx < bytes.count && (bytes[tIdx] & 0x80) != 0 { tIdx += 1 }
                                if tIdx < bytes.count { tIdx += 1 }
                            }
                            if tIdx < bytes.count {
                                let lb = bytes[tIdx]
                                tIdx += 1
                                if lb == 0x80 {
                                    depth += 1
                                    cursor = tIdx
                                    continue
                                } else if (lb & 0x80) == 0 {
                                    cursor = tIdx + Int(lb)
                                    continue
                                } else {
                                    let nl = Int(lb & 0x7F)
                                    if tIdx + nl <= bytes.count {
                                        var subLen = 0
                                        for _ in 0..<nl {
                                            subLen = (subLen << 8) | Int(bytes[tIdx])
                                            tIdx += 1
                                        }
                                        cursor = tIdx + subLen
                                        continue
                                    }
                                }
                            }
                        }
                        cursor += 1
                    }
                    let value = Array(bytes[contentStart..<contentEnd])
                    let rawEnd = min(contentEnd + 2, bytes.count)
                    let raw = Array(bytes[nodeStart..<rawEnd])
                    nodes.append(TLVNode(tag: tag, length: value.count, value: value, rawBytes: raw))
                    index = rawEnd
                    continue
                } else if index + numLenBytes <= bytes.count && numLenBytes <= 4 {
                    for _ in 0..<numLenBytes {
                        length = (length << 8) | Int(bytes[index])
                        index += 1
                    }
                } else {
                    break
                }
            }

            // Read Value
            if index + length <= bytes.count {
                let value = Array(bytes[index..<(index + length)])
                let raw = Array(bytes[nodeStart..<(index + length)])
                index += length
                nodes.append(TLVNode(tag: tag, length: length, value: value, rawBytes: raw))
            } else {
                let value = Array(bytes[index..<bytes.count])
                let raw = Array(bytes[nodeStart..<bytes.count])
                index = bytes.count
                nodes.append(TLVNode(tag: tag, length: value.count, value: value, rawBytes: raw))
                break
            }
        }

        return nodes
    }

    public static func findNode(tag: UInt32, in nodes: [TLVNode]) -> TLVNode? {
        for node in nodes {
            if node.tagValue == tag {
                return node
            }
            if node.isConstructed {
                let children = parse(bytes: node.value)
                if let found = findNode(tag: tag, in: children) {
                    return found
                }
            }
        }
        return nil
    }

    public static func findDirectChild(tag: UInt32, in node: TLVNode) -> TLVNode? {
        return node.children.first { $0.tagValue == tag }
    }

    // MARK: - BER-TLV Encoding

    public static func encodeLength(_ length: Int) -> [UInt8] {
        if length < 128 {
            return [UInt8(length)]
        } else if length < 256 {
            return [0x81, UInt8(length)]
        } else if length < 65536 {
            return [0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        } else {
            return [0x83, UInt8((length >> 16) & 0xFF), UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
        }
    }

    public static func encodeTLV(tag: [UInt8], value: [UInt8]) -> [UInt8] {
        return tag + encodeLength(value.count) + value
    }

    // MARK: - OID Encoding / Decoding

    public static func decodeOID(_ bytes: [UInt8]) -> String? {
        guard !bytes.isEmpty else { return nil }
        var components: [UInt64] = []
        let first = bytes[0]
        if first < 40 {
            components.append(0)
            components.append(UInt64(first))
        } else if first < 80 {
            components.append(1)
            components.append(UInt64(first - 40))
        } else {
            components.append(2)
            components.append(UInt64(first - 80))
        }

        var index = 1
        while index < bytes.count {
            var value: UInt64 = 0
            while index < bytes.count {
                let b = bytes[index]
                index += 1
                value = (value << 7) | UInt64(b & 0x7F)
                if (b & 0x80) == 0 {
                    break
                }
            }
            components.append(value)
        }
        return components.map { String($0) }.joined(separator: ".")
    }

    public static func encodeOID(_ oid: String) -> [UInt8]? {
        let parts = oid.split(separator: ".").compactMap { UInt64($0) }
        guard parts.count >= 2 else { return nil }
        var out: [UInt8] = [UInt8(parts[0] * 40 + parts[1])]
        for part in parts.dropFirst(2) {
            var v = part
            var encoded: [UInt8] = [UInt8(v & 0x7F)]
            v >>= 7
            while v > 0 {
                encoded.insert(UInt8((v & 0x7F) | 0x80), at: 0)
                v >>= 7
            }
            out.append(contentsOf: encoded)
        }
        return out
    }

    // MARK: - Image Extraction

    public static func extractJPEGBytes(from bytes: [UInt8]) -> [UInt8]? {
        // JPEG start-of-image signature (FF D8 FF)
        let jpegSignature: [UInt8] = [0xFF, 0xD8, 0xFF]
        if let idx = findSignature(jpegSignature, in: bytes) {
            return Array(bytes[idx..<bytes.count])
        }

        // JPEG 2000 start-of-image signature (00 00 00 0C 6A 50 20 20)
        let jp2Signature: [UInt8] = [0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20]
        if let idx = findSignature(jp2Signature, in: bytes) {
            return Array(bytes[idx..<bytes.count])
        }

        // JPEG 2000 raw codestream signature (FF 4F FF 51)
        let j2kSignature: [UInt8] = [0xFF, 0x4F, 0xFF, 0x51]
        if let idx = findSignature(j2kSignature, in: bytes) {
            return Array(bytes[idx..<bytes.count])
        }

        return nil
    }

    private static func findSignature(_ signature: [UInt8], in bytes: [UInt8]) -> Int? {
        guard bytes.count >= signature.count else { return nil }
        for i in 0...(bytes.count - signature.count) {
            var found = true
            for j in 0..<signature.count {
                if bytes[i + j] != signature[j] {
                    found = false
                    break
                }
            }
            if found {
                return i
            }
        }
        return nil
    }
}
