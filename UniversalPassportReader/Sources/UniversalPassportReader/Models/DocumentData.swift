import UIKit

public struct DocumentData: Identifiable {
    public var id: String { documentNumber }

    public let documentType: String // e.g. "Passport", "ID Card", "Visa"
    public let documentNumber: String
    public let issuingCountry: String
    public let expiryDate: Date?
    public let lastName: String
    public let firstName: String
    public let nationality: String
    public let dateOfBirth: Date?
    public let gender: String // "M", "F", "X" or "U"
    public let personalNumber: String?
    public let faceImage: UIImage?
    public let isBACAuthenticated: Bool
    public let isPassiveAuthenticated: Bool
    public let authProtocolUsed: String
    public let isMRZValid: Bool
    public let mrzCheckDigitDetails: [String: Bool]
    public let passiveAuthResult: PassiveAuthResult
    public let activeAuthResult: ActiveAuthResult
    public let chipAuthResult: ChipAuthResult
    public let terminalAuthResult: TerminalAuthResult
    public let availableDataGroups: [Int]
    public let readDataGroups: [Int]

    public init(
        documentType: String,
        documentNumber: String,
        issuingCountry: String,
        expiryDate: Date?,
        lastName: String,
        firstName: String,
        nationality: String,
        dateOfBirth: Date?,
        gender: String,
        personalNumber: String? = nil,
        faceImage: UIImage? = nil,
        isBACAuthenticated: Bool = false,
        isPassiveAuthenticated: Bool = false,
        authProtocolUsed: String = "None",
        isMRZValid: Bool = false,
        mrzCheckDigitDetails: [String: Bool] = [:],
        passiveAuthResult: PassiveAuthResult? = nil,
        activeAuthResult: ActiveAuthResult = .notPerformed,
        chipAuthResult: ChipAuthResult = .notPerformed,
        terminalAuthResult: TerminalAuthResult = .notPerformed,
        availableDataGroups: [Int] = [],
        readDataGroups: [Int] = []
    ) {
        self.documentType = documentType
        self.documentNumber = documentNumber
        self.issuingCountry = issuingCountry
        self.expiryDate = expiryDate
        self.lastName = lastName
        self.firstName = firstName
        self.nationality = nationality
        self.dateOfBirth = dateOfBirth
        self.gender = gender
        self.personalNumber = personalNumber
        self.faceImage = faceImage
        self.isBACAuthenticated = isBACAuthenticated
        let resolvedPA = passiveAuthResult ?? (isPassiveAuthenticated
            ? PassiveAuthResult(status: .verified, details: "Verified.")
            : .notPerformed)
        self.passiveAuthResult = resolvedPA
        self.isPassiveAuthenticated = resolvedPA.status.isVerified
        self.activeAuthResult = activeAuthResult
        self.chipAuthResult = chipAuthResult
        self.terminalAuthResult = terminalAuthResult
        self.authProtocolUsed = authProtocolUsed
        self.isMRZValid = isMRZValid
        self.mrzCheckDigitDetails = mrzCheckDigitDetails
        self.availableDataGroups = availableDataGroups
        self.readDataGroups = readDataGroups
    }

    public var age: Int? {
        guard let dateOfBirth = dateOfBirth else { return nil }
        let calendar = Calendar.current
        let ageComponents = calendar.dateComponents([.year], from: dateOfBirth, to: Date())
        return ageComponents.year
    }
}
