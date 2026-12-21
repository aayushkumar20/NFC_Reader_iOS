import Foundation

public struct ParsedMRZ {
    public let documentType: String // "Passport", "ID Card", "Visa", or "Document"
    public let documentNumber: String
    public let birthDate: Date?
    public let birthDateString: String // YYMMDD
    public let expiryDate: Date?
    public let expiryDateString: String // YYMMDD
    public let firstName: String
    public let lastName: String
    public let nationality: String
    public let issuingCountry: String
    public let gender: String
    public let personalNumber: String?
    public let rawString: String
    public let checkDigitResults: [String: Bool]
    public let isValid: Bool

    public init(
        documentType: String,
        documentNumber: String,
        birthDate: Date?,
        birthDateString: String,
        expiryDate: Date?,
        expiryDateString: String,
        firstName: String,
        lastName: String,
        nationality: String,
        issuingCountry: String,
        gender: String,
        personalNumber: String?,
        rawString: String,
        checkDigitResults: [String: Bool] = [:],
        isValid: Bool = true
    ) {
        self.documentType = documentType
        self.documentNumber = documentNumber
        self.birthDate = birthDate
        self.birthDateString = birthDateString
        self.expiryDate = expiryDate
        self.expiryDateString = expiryDateString
        self.firstName = firstName
        self.lastName = lastName
        self.nationality = nationality
        self.issuingCountry = issuingCountry
        self.gender = gender
        self.personalNumber = personalNumber
        self.rawString = rawString
        self.checkDigitResults = checkDigitResults
        self.isValid = isValid
    }
}

public class MRZParser {

    public static func cleanNumeric(_ input: String) -> String {
        var result = ""
        for char in input.uppercased() {
            switch char {
            case "O", "D": result.append("0")
            case "I", "L", "J": result.append("1")
            case "Z": result.append("2")
            case "S": result.append("5")
            case "B": result.append("8")
            case "G": result.append("6")
            case "T": result.append("7")
            case let c where c.isNumber: result.append(c)
            default: break
            }
        }
        return result
    }

    public static func cleanAlpha(_ input: String) -> String {
        return input.uppercased().map { char -> String in
            switch char {
            case "0": return "O"
            case "1": return "I"
            case "2": return "Z"
            case "5": return "S"
            case "8": return "B"
            default: return String(char)
            }
        }.joined()
    }

    public static func verifyCheckDigit(field: String, checkChar: String) -> Bool {
        let trimmed = checkChar.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count == 1 else { return false }
        if trimmed == "<" {
            // Optional empty field may use '<' as filler check digit
            return field.allSatisfy { $0 == "<" }
        }
        return PassportCrypto.mrzCheckDigit(field) == trimmed
    }

    private static func substring(_ str: String, _ start: Int, _ length: Int) -> String {
        let chars = Array(str)
        guard start >= 0, start + length <= chars.count else { return "" }
        return String(chars[start..<(start + length)])
    }

    private static func parseNames(_ nameField: String) -> (lastName: String, firstName: String) {
        let components = nameField.components(separatedBy: "<<")
        let lastName = components.first?.replacingOccurrences(of: "<", with: " ").trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        var firstName = ""
        if components.count > 1 {
            firstName = components[1].replacingOccurrences(of: "<", with: " ").trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return (lastName, firstName)
    }

    private static func parseDate(yyyymmdd: String) -> Date? {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyyMMdd"
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        return formatter.date(from: yyyymmdd)
    }

    public static func parseBirthDate(_ yy: String, mm: String, dd: String) -> Date? {
        guard let yearVal = Int(cleanNumeric(yy)) else { return nil }
        let currentYear = Calendar.current.component(.year, from: Date()) % 100
        let century = yearVal > currentYear ? 1900 : 2000
        let yyyy = String(format: "%04d", century + yearVal)
        return parseDate(yyyymmdd: yyyy + cleanNumeric(mm) + cleanNumeric(dd))
    }

    public static func parseExpiryDate(_ yy: String, mm: String, dd: String) -> Date? {
        guard let yearVal = Int(cleanNumeric(yy)) else { return nil }
        let century = yearVal < 80 ? 2000 : 1900
        let yyyy = String(format: "%04d", century + yearVal)
        return parseDate(yyyymmdd: yyyy + cleanNumeric(mm) + cleanNumeric(dd))
    }

    public static func parse(lines: [String]) -> ParsedMRZ? {
        let cleanLines = lines.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: " ", with: "") }

        if cleanLines.count == 2 {
            let line1 = cleanLines[0]
            let line2 = cleanLines[1]

            if line1.count == 44 && line2.count == 44 {
                return parseTD3(line1: line1, line2: line2)
            } else if line1.count == 36 && line2.count == 36 {
                return parseTD2(line1: line1, line2: line2)
            }
        } else if cleanLines.count == 3 {
            let line1 = cleanLines[0]
            let line2 = cleanLines[1]
            let line3 = cleanLines[2]

            if line1.count == 30 && line2.count == 30 && line3.count == 30 {
                return parseTD1(line1: line1, line2: line2, line3: line3)
            }
        }

        return nil
    }

    // TD3 Format - 2 lines, 44 characters (Passports, Visas, Residence Cards)
    private static func parseTD3(line1: String, line2: String) -> ParsedMRZ? {
        guard line1.count == 44, line2.count == 44 else { return nil }

        let docType = substring(line1, 0, 2)
        let typeStr = classifyDocumentType(docType)

        let issuingCountry = cleanAlpha(substring(line1, 2, 3))
        let namesField = substring(line1, 5, 39)
        let (lastName, firstName) = parseNames(namesField)

        // Line 2: DocNum(0..9) CD(9) Nat(10..13) DOB(13..19) CD(19) Sex(20) DOE(21..27) CD(27) Optional(28..42) CD(42) Composite(43)
        let docNumRaw = substring(line2, 0, 9)
        let docNumCD = substring(line2, 9, 1)
        let docNum = docNumRaw.replacingOccurrences(of: "<", with: "")
        let nationality = cleanAlpha(substring(line2, 10, 3))

        let dobStr = substring(line2, 13, 6)
        let dobCD = substring(line2, 19, 1)
        let birthDate = parseBirthDate(substring(dobStr, 0, 2), mm: substring(dobStr, 2, 2), dd: substring(dobStr, 4, 2))

        let gender = substring(line2, 20, 1).uppercased()

        let doeStr = substring(line2, 21, 6)
        let doeCD = substring(line2, 27, 1)
        let expiryDate = parseExpiryDate(substring(doeStr, 0, 2), mm: substring(doeStr, 2, 2), dd: substring(doeStr, 4, 2))

        let optionalRaw = substring(line2, 28, 14)
        let optionalCD = substring(line2, 42, 1)
        let compositeCD = substring(line2, 43, 1)
        let personalNum = optionalRaw.replacingOccurrences(of: "<", with: "")

        let compositeInput = docNumRaw + docNumCD + dobStr + dobCD + doeStr + doeCD + optionalRaw + optionalCD
        let checks: [String: Bool] = [
            "documentNumber": verifyCheckDigit(field: docNumRaw, checkChar: docNumCD),
            "birthDate": verifyCheckDigit(field: dobStr, checkChar: dobCD),
            "expiryDate": verifyCheckDigit(field: doeStr, checkChar: doeCD),
            "optionalData": verifyCheckDigit(field: optionalRaw, checkChar: optionalCD),
            "composite": verifyCheckDigit(field: compositeInput, checkChar: compositeCD)
        ]
        let isValid = checks.values.allSatisfy { $0 }

        return ParsedMRZ(
            documentType: typeStr,
            documentNumber: docNum,
            birthDate: birthDate,
            birthDateString: dobStr,
            expiryDate: expiryDate,
            expiryDateString: doeStr,
            firstName: firstName,
            lastName: lastName,
            nationality: nationality,
            issuingCountry: issuingCountry,
            gender: gender == "M" || gender == "F" ? gender : "X",
            personalNumber: personalNum.isEmpty ? nil : personalNum,
            rawString: line1 + "\n" + line2,
            checkDigitResults: checks,
            isValid: isValid
        )
    }

    // TD1 Format - 3 lines, 30 characters (Standard ID Cards, Residence Permits)
    private static func parseTD1(line1: String, line2: String, line3: String) -> ParsedMRZ? {
        guard line1.count == 30, line2.count == 30, line3.count == 30 else { return nil }

        let docType = substring(line1, 0, 2)
        let issuingCountry = cleanAlpha(substring(line1, 2, 3))
        var docNumRaw = substring(line1, 5, 9)
        var docNumCD = substring(line1, 14, 1)
        let optional1 = substring(line1, 15, 15)

        // ICAO 9303 extended document number (> 9 chars): docNumCD == '<' and continuation is in optional1
        var docNumExtended = docNumRaw
        if docNumCD == "<" {
            let optTrim = optional1.trimmingCharacters(in: CharacterSet(charactersIn: "<"))
            if optTrim.count >= 2 {
                docNumExtended = docNumRaw + String(optTrim.dropLast())
                docNumCD = String(optTrim.suffix(1))
                docNumRaw = docNumExtended
            }
        }
        let docNum = docNumExtended.replacingOccurrences(of: "<", with: "")

        let dobStr = substring(line2, 0, 6)
        let dobCD = substring(line2, 6, 1)
        let birthDate = parseBirthDate(substring(dobStr, 0, 2), mm: substring(dobStr, 2, 2), dd: substring(dobStr, 4, 2))

        let gender = substring(line2, 7, 1).uppercased()

        let doeStr = substring(line2, 8, 6)
        let doeCD = substring(line2, 14, 1)
        let expiryDate = parseExpiryDate(substring(doeStr, 0, 2), mm: substring(doeStr, 2, 2), dd: substring(doeStr, 4, 2))

        let nationality = cleanAlpha(substring(line2, 15, 3))
        let optional2 = substring(line2, 18, 11)
        let compositeCD = substring(line2, 29, 1)

        let (lastName, firstName) = parseNames(line3)
        let typeStr = classifyDocumentType(docType)

        let rawDocField = substring(line1, 5, 10) // docNum(9) + CD(1)
        let compositeInput = rawDocField + optional1 + dobStr + dobCD + doeStr + doeCD + optional2
        let checks: [String: Bool] = [
            "documentNumber": verifyCheckDigit(field: docNumRaw, checkChar: docNumCD),
            "birthDate": verifyCheckDigit(field: dobStr, checkChar: dobCD),
            "expiryDate": verifyCheckDigit(field: doeStr, checkChar: doeCD),
            "composite": verifyCheckDigit(field: compositeInput, checkChar: compositeCD)
        ]
        let isValid = checks.values.allSatisfy { $0 }

        let optCombined = (optional1 + optional2).replacingOccurrences(of: "<", with: "")

        return ParsedMRZ(
            documentType: typeStr,
            documentNumber: docNum,
            birthDate: birthDate,
            birthDateString: dobStr,
            expiryDate: expiryDate,
            expiryDateString: doeStr,
            firstName: firstName,
            lastName: lastName,
            nationality: nationality,
            issuingCountry: issuingCountry,
            gender: gender == "M" || gender == "F" ? gender : "X",
            personalNumber: optCombined.isEmpty ? nil : optCombined,
            rawString: line1 + "\n" + line2 + "\n" + line3,
            checkDigitResults: checks,
            isValid: isValid
        )
    }

    // TD2 Format - 2 lines, 36 characters (Visas & Older ID Cards)
    private static func parseTD2(line1: String, line2: String) -> ParsedMRZ? {
        guard line1.count == 36, line2.count == 36 else { return nil }

        let docType = substring(line1, 0, 2)
        let issuingCountry = cleanAlpha(substring(line1, 2, 3))
        let namesField = substring(line1, 5, 31)
        let (lastName, firstName) = parseNames(namesField)

        let docNumRaw = substring(line2, 0, 9)
        let docNumCD = substring(line2, 9, 1)
        let docNum = docNumRaw.replacingOccurrences(of: "<", with: "")
        let nationality = cleanAlpha(substring(line2, 10, 3))

        let dobStr = substring(line2, 13, 6)
        let dobCD = substring(line2, 19, 1)
        let birthDate = parseBirthDate(substring(dobStr, 0, 2), mm: substring(dobStr, 2, 2), dd: substring(dobStr, 4, 2))

        let gender = substring(line2, 20, 1).uppercased()

        let doeStr = substring(line2, 21, 6)
        let doeCD = substring(line2, 27, 1)
        let expiryDate = parseExpiryDate(substring(doeStr, 0, 2), mm: substring(doeStr, 2, 2), dd: substring(doeStr, 4, 2))

        let optionalRaw = substring(line2, 28, 7)
        let compositeCD = substring(line2, 35, 1)
        let personalNum = optionalRaw.replacingOccurrences(of: "<", with: "")

        let compositeInput = docNumRaw + docNumCD + dobStr + dobCD + doeStr + doeCD + optionalRaw
        let checks: [String: Bool] = [
            "documentNumber": verifyCheckDigit(field: docNumRaw, checkChar: docNumCD),
            "birthDate": verifyCheckDigit(field: dobStr, checkChar: dobCD),
            "expiryDate": verifyCheckDigit(field: doeStr, checkChar: doeCD),
            "composite": verifyCheckDigit(field: compositeInput, checkChar: compositeCD)
        ]
        let isValid = checks.values.allSatisfy { $0 }

        return ParsedMRZ(
            documentType: classifyDocumentType(docType),
            documentNumber: docNum,
            birthDate: birthDate,
            birthDateString: dobStr,
            expiryDate: expiryDate,
            expiryDateString: doeStr,
            firstName: firstName,
            lastName: lastName,
            nationality: nationality,
            issuingCountry: issuingCountry,
            gender: gender == "M" || gender == "F" ? gender : "X",
            personalNumber: personalNum.isEmpty ? nil : personalNum,
            rawString: line1 + "\n" + line2,
            checkDigitResults: checks,
            isValid: isValid
        )
    }

    private static func classifyDocumentType(_ docType: String) -> String {
        if docType.hasPrefix("P") {
            return "Passport"
        } else if docType.hasPrefix("V") {
            return "Visa"
        } else if docType.hasPrefix("I") || docType.hasPrefix("A") || docType.hasPrefix("C") {
            return "ID Card"
        } else {
            return "Document"
        }
    }
}
