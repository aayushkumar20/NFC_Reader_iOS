# UniversalPassportReader iOS Framework

[![iOS Build, Test, and Quality CI](https://github.com/aayushkumar20/NFC_Reader_iOS/actions/workflows/ci.yml/badge.svg)](https://github.com/aayushkumar20/NFC_Reader_iOS/actions/workflows/ci.yml)
[![CodeQL Security Scan](https://github.com/aayushkumar20/NFC_Reader_iOS/actions/workflows/codeql.yml/badge.svg)](https://github.com/aayushkumar20/NFC_Reader_iOS/actions/workflows/codeql.yml)

![Universal NFC Reader Banner](universal_nfc_reader_banner.png)

### 📱 Live Application Walkthrough Flow
<p align="center">
  <img src="app_flow_animation.gif" width="300" alt="App Flow Walkthrough" />
</p>

A premium, production-grade iOS framework built from scratch with **zero external dependencies** to read and verify NFC-enabled electronic passports (ePassports) and identity cards (eIDs) from all over the world. 

It implements the Machine Readable Travel Document (MRTD) standard defined by the **International Civil Aviation Organization (ICAO Doc 9303)**.

---

## 🏛️ Architecture Overview

The library employs a hybrid architecture, combining the portability, speed, and safety of C++ for core cryptographic and data parsing algorithms with modern Swift/SwiftUI for platform integration, camera OCR scanning, and premium haptic HUDs.

```
                  ┌──────────────────────────────┐
                  │      iOS Client App          │
                  └──────────────┬───────────────┘
                                 │ Links & Embeds
                  ┌──────────────▼───────────────┐
                  │ UniversalPassportReader.     │  SwiftUI HUD views, Camera OCR
                  │          xcframework         │  & CoreNFC tag handlers
                  └──────────────┬───────────────┘
                                 │ Swift-to-C Bridging Interface
                  ┌──────────────▼───────────────┐
                  │   UniversalPassportReader    │  High-performance C++ engine
                  │          C++ Core            │  handling BAC & ASN.1 / TLV
                  └──────────────────────────────┘
```

### 1. High-Performance C++ Core Engine
Located under `UniversalPassportReader/Sources/UniversalPassportReaderCore/`:
* **`Crypto/PassportCrypto` ([.hpp](UniversalPassportReader/Sources/UniversalPassportReaderCore/Crypto/PassportCrypto.hpp) / [.cpp](UniversalPassportReader/Sources/UniversalPassportReaderCore/Crypto/PassportCrypto.cpp))**:
  * **Hashing**: SHA-1, SHA-256, SHA-384, and SHA-512 via CommonCrypto.
  * **Basic Access Control (BAC)**: Key derivation function (KDF) with ICAO Doc 9303 **DES odd parity adjustment**, Triple-DES CBC/ECB, and ISO 9797-1 MAC Algorithm 3 (Retail MAC).
  * **PACE / AES Cryptography**: AES-128/192/256 CBC/ECB, **RFC 4493 AES-CMAC**, and generic ICAO Doc 9303 KDF (`c=1` enc, `c=2` mac, `c=3` PACE `K_pi`).
* **`Crypto/ECMath` ([.hpp](UniversalPassportReader/Sources/UniversalPassportReaderCore/Crypto/ECMath.hpp) / [.cpp](UniversalPassportReader/Sources/UniversalPassportReaderCore/Crypto/ECMath.cpp))**:
  * Zero-dependency arbitrary-precision EC, DH, and RSA engine.
  * **All 7 ICAO Elliptic Curves** for PACE-ECDH-GM & ECDSA: **NIST P-256 / P-384 / P-521** and **Brainpool P256r1 / P320r1 / P384r1 / P512r1** (note: Apple CryptoKit does not support Brainpool).
  * **MODP DH Groups** (1024-bit & 2048-bit) for PACE-DH-GM and raw RSA modular exponentiation for ISO/IEC 9796-2 Active Authentication.
* **`NFC/ASN1Parser` ([.hpp](UniversalPassportReader/Sources/UniversalPassportReaderCore/NFC/ASN1Parser.hpp) / [.cpp](UniversalPassportReader/Sources/UniversalPassportReaderCore/NFC/ASN1Parser.cpp))**:
  * **BER-TLV Parsing**: Recursive short/long-form ASN.1 decoder.
  * **Biometric Extractor**: Scans files for JPEG (`FF D8 FF`) and JPEG 2000 headers to isolate raw biometric face photos.
* **`UniversalPassportReaderCore` ([.h](UniversalPassportReader/Sources/UniversalPassportReaderCore/include/UniversalPassportReaderCore.h) / [.cpp](UniversalPassportReader/Sources/UniversalPassportReaderCore/UniversalPassportReaderCore.cpp))**:
  * C-linkage APIs bridging C++ crypto/EC/DH/RSA functions directly to Swift without Objective-C++.

### 2. Native Swift Platform Layer
* **`MRZ/MRZScanner` & `MRZParser`**: Camera OCR (`AVCaptureSession` + `Vision`) reading **TD3** (2×44), **TD1** (3×30, including extended document numbers), and **TD2** (2×36). Accepts **any document prefix worldwide** and validates OCR reads via **ICAO MRZ check digits** (document number, DOB, DOE, optional data, and composite check digit).
* **`NFC/SecurityInfos` & `ASN1Parser`**: Parses `EF.CardAccess` (`PACEInfo` OIDs), `EF.COM` (available data groups), BER indefinite-length encodings, raw TLV bytes, and OIDs.
* **`NFC/PACEProtocol` & `SecureMessaging`**: Implements **PACE-ECDH-GM** and **PACE-DH-GM** (`MSE:Set AT` with parameter ID `0x84` + `GA1`–`GA4` mutual authentication tokens) for **MRZ / CAN / PIN / PUK**, plus unified **3DES + Retail MAC** (8-byte SSC) and **AES-128/192/256 + truncated AES-CMAC** (16-byte SSC) secure messaging.
* **`NFC/PassportNFCReader`**: Attempts **PACE first** (`EF.CardAccess`), gracefully falls back to **BAC** for MRZ credentials, reads `EF.COM`, `DG1`, `DG2`, optional `DG11`/`DG12`/`DG14`/`DG15`, and `EF.SOD`, then runs Passive and Active Authentication.
* **`Auth/CSCACertificateStore`**: Thread-safe trust store loading **DER**, **PEM**, **ICAO Master Lists (`.ml` / `.mls` CMS `2.23.136.1.1.2`)**, and **PKD LDIF** files, with automatic bundle loading and strict CSCA-anchored X.509 validation.
* **`Auth/PassiveAuthenticator`**: Parses `EF.SOD`, verifies hashes for all read data groups, checks `signedAttrs` `messageDigest`, verifies Document Signer CMS signatures (RSA PKCS#1 v1.5, RSA-PSS, ECDSA NIST & Brainpool), and checks the CSCA chain.
* **`Auth/ActiveAuthenticator`**: Parses `EF.DG15` and verifies chip possession via **RSA (ISO/IEC 9796-2 Scheme 1)** or **ECDSA** (`r || s` / DER on NIST & Brainpool).
* **`UI Overlay`**: Glassmorphic camera aligner, haptic triggers, pulsing NFC HUD, and results dashboard displaying auth protocol, MRZ check digit status, Passive Auth (`VERIFIED` / `NO CSCA` / `FAILED`), Active Auth (`PASSED` / `FAILED` / `N/A`), and read data groups.

---

## 🌍 Supported Protocols & Country Certificates

| Layer | Supported |
|---|---|
| **Access Protocols** | **PACE-ECDH-GM** (preferred), **PACE-DH-GM**, **BAC** (automatic fallback for MRZ), Plain read |
| **Credentials** | MRZ (TD1/TD2/TD3), **CAN** (via real PACE), Custom 16-byte hex keys, None/Plain |
| **Ciphers & MACs** | AES-256/192/128-CBC + AES-CMAC, 3DES-CBC + Retail MAC (ISO 9797-1 Alg 3) |
| **Elliptic Curves & DH** | NIST P-256, P-384, P-521; Brainpool P256r1, P320r1, P384r1, P512r1; MODP DH 1024/2048 |
| **Validation & Auth** | MRZ Check Digits, **Passive Authentication (PA)** (`EF.SOD`), **Active Authentication (AA)** (`EF.DG15`), **EAC Chip & Terminal Auth (CA + TA)** (runtime `EACCredentials`) |
| **Data Groups Read** | `EF.CardAccess`, `EF.COM`, `DG1`, `DG2`, optional `DG11`, `DG12`, `DG14`, `DG15`, `EF.SOD` (+ `DG3`/`DG4` when authorized TA succeeds) |

### Bundled CSCA Master List (Passive Authentication)
`PassportReaderDemo` bundles the official **Dutch NPKD CSCA Master List** (`PassportReaderDemo/CSCA/NL_MASTERLIST.mls`, signed `09-11-2026`, **428 global CSCA self-signed root certificates**, **427** loaded by Apple's `SecCertificate` trust store), redistributed unaltered under **CC BY 4.0** from `npkd.nl` (see [ATTRIBUTION.md](PassportReaderDemo/CSCA/ATTRIBUTION.md)).

To refresh `NL_MASTERLIST.mls` or add additional official Master Lists (e.g., from [ICAO PKD](https://pkddownload.icao.int/) or Germany BSI):
```bash
# Refresh the official Dutch Master List (<= 1x/day per npkd.nl terms)
./scripts/update_csca_masterlist.sh --fetch-nl

# Or install another downloaded .ml / .ldif / .pem / .der file
./scripts/update_csca_masterlist.sh path/to/masterlist.ml
```

> **Runtime EAC (CA + TA) support for authorized organizations:** If you hold authorized CVC certificates and an Inspection System private key issued by a country's CVCA/DV, pass `EACCredentials` directly to `PassportScannerView(authKey:eacCredentials:...)` or `PassportNFCReader.eacCredentials`. When TA succeeds, `DG3`/`DG4` are read automatically. No restricted government private keys are bundled in this repository.

---

## 🔐 Custom Authentication Credentials

Developers can feed custom authentication configurations using the `PassportAuthKey` enum in `PassportNFCReader`:

```swift
public enum PassportAuthKey: Hashable {
    case mrz(documentNumber: String, birthDateString: String, expiryDateString: String)
    case customHex(kEncHex: String, kMacHex: String)
    case can(String)
    case none
}
```

### Usage Options:
* **`mrz`**: Attempts PACE-GM first using the MRZ credentials, falling back automatically to BAC (3DES + Retail MAC) on older chips.
* **`can`**: Authenticates via real PACE (ECDH-GM / DH-GM) using the 6-digit Card Access Number (CAN) printed on the front of ID cards and modern passports.
* **`customHex`**: Supply arbitrary 16-byte raw BAC keys directly as hexadecimal strings (`kEnc` and `kMac`).
* **`none`**: Bypasses the mutual authentication handshake and initiates plain, unencrypted ISO-7816 file reads.

### UI Integration Screenshot:
![Custom Credentials UI Panel](custom_credentials_ui.png)

### Opening the Scanner view with Custom Keys:

```swift
import SwiftUI
import UniversalPassportReader

struct ContentView: View {
    @State private var showingScanner = false
    
    // Example: Initiate direct NFC scan with a custom CAN key
    let customKey = PassportAuthKey.can("123456")
    
    var body: some View {
        Button("Start Custom CAN Scan") {
            showingScanner = true
        }
        .fullScreenCover(isPresented: $showingScanner) {
            PassportScannerView(authKey: customKey, onScanCompleted: { doc in
                print("Document Scanned: \(doc.firstName)")
            }, onDismiss: {
                showingScanner = false
            })
        }
    }
}
```

---

## 🛠️ Developer Guide & Making Changes

When updating or making modifications to the framework code, developers should follow these steps to ensure everything compiles and links correctly:

1. **Modify Source Files**: Change code in `UniversalPassportReader/Sources/UniversalPassportReader/`.
2. **Rebuild the XCFramework**: The demo app links to the packaged xcframework in the root directory. To compile your updates and refresh the xcframework, run the helper script:
   ```bash
   ./build_xcframework.sh
   ```
3. **Verify locally**: Build the client app target `PassportReaderDemo` inside Xcode.

---

## ⏱️ Benchmarking & Performance Stats

A standalone benchmarking script [benchmark.swift](benchmark.swift) is included to measure the execution time of the low-level C++ cryptographic engine and key derivation algorithms.

### Run Benchmarks Locally:
```bash
# Compile and run the benchmarks
swiftc -o run_benchmarks benchmark.swift UniversalPassportReader/Sources/UniversalPassportReaderCore/UniversalPassportReaderCore.cpp UniversalPassportReader/Sources/UniversalPassportReaderCore/Crypto/PassportCrypto.cpp UniversalPassportReader/Sources/UniversalPassportReaderCore/Crypto/ECMath.cpp UniversalPassportReader/Sources/UniversalPassportReaderCore/NFC/ASN1Parser.cpp -lc++ -I UniversalPassportReader/Sources/UniversalPassportReaderCore -I UniversalPassportReader/Sources/UniversalPassportReaderCore/include
./run_benchmarks
```

### Execution Results (Apple Silicon M-series):
```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                      UniversalPassportReader Core Engine Benchmark                     │
├────────────────────────────────┬────────────┬────────────────┬─────────────────────────┤
│ Benchmark Operation            │ Iterations │ Total Time     │ Time/Iteration          │
├────────────────────────────────┼────────────┼────────────────┼─────────────────────────┤
│ BAC Key Derivation (KDF)       │       5000 │        0.0590 s │        0.011805 ms │
│ MRZ Check Digit Calculation    │      20000 │        0.0201 s │        0.001006 ms │
│ Retail MAC Computation (1KB)   │       1000 │        0.0688 s │        0.068844 ms │
│ 3DES CBC Encryption (2KB)      │       1000 │        0.1146 s │        0.114643 ms │
└────────────────────────────────┴────────────┴────────────────┴─────────────────────────┘
```

---

## 🚀 GitHub Actions CI & Security Pipeline

Two continuous integration workflows are configured under `.github/workflows/`:

### 1. Build, Test, and Performance Validation (`ci.yml`)
Runs on every push or pull request to check:
* **Code Quality**: Executes `swiftlint` to verify code-correctness and style compliance.
* **Unit Testing**: Installs `xcodegen`, generates the Xcode framework structure, and executes the suite of **28 Unit Tests** (covering all 7 ICAO curves, RFC 4493 AES-CMAC vectors, PACE-ECDH-GM/DH-GM, 3DES/AES-256 secure messaging, MRZ check digit validation, `EF.CardAccess`/`EF.COM`/`EF.DG14` parsing, ISO 9796-2 Active Authentication, Passive Authentication, EAC CVC/CA/TA simulations, and CSCA store checks) on the iOS Simulator target.
* **Compilation**: Compiles the framework, packages the xcframework bundle, and builds the demo app target.
* **Regression Check**: Automatically compiles and executes the core benchmarking utility to verify no logic or execution speed regressions were introduced.

### 2. CodeQL Security Vulnerability Scan (`codeql.yml`)
GitHub's automated security analysis database scans the repository weekly and on updates:
* **Languages**: Scans both C++ and Swift targets.
* **Audit Levels**: Performed at `security-extended` and `security-and-quality` rulesets to detect potential buffer overflows, memory allocation issues, or insecure cryptographic configurations. Results are uploaded directly to the repository's **Security -> Code scanning** alerts tab on GitHub.

### 3. Automated Release Package & Demo App IPA (`release.yml`)
Triggers on version tag pushes (e.g., `v1.0.0`) to build production artifacts:
* **Framework Binary**: Compiles the final production slices and compresses `UniversalPassportReader.xcframework.zip`.
- **Demo App IPA**: Builds an **unsigned testing IPA** `PassportReaderDemo.ipa`. Developers can download this IPA, sign it with their own Apple Developer Certificate/custom bundle ID (using AltStore, Sideloadly, or Xcode), and sideload it directly onto physical devices to test biometric card reading live.
* **Upload**: Publishes the artifacts automatically to the GitHub Release matching the tag.

----

## 📱 Client App Setup & Integration

You can integrate the library using one of the following methods:

### Method 1: Swift Package Manager (SPM — Recommended)
In Xcode, select **File → Add Package Dependencies…** and enter:
```
https://github.com/aayushkumar20/NFC_Reader_iOS.git
```
Or add it to your `Package.swift`:
```swift
dependencies: [
    .package(url: "https://github.com/aayushkumar20/NFC_Reader_iOS.git", branch: "main")
]
```
The package defines two source targets (`UniversalPassportReaderCore` for the C++ engine and `UniversalPassportReader` for the Swift/SwiftUI layer) with zero external dependencies.

### Method 2: CocoaPods Integration
Add the pod specification targeting the repository source to your `Podfile`:

```ruby
target 'YourAppTarget' do
  use_frameworks!
  
  # Point directly to the git repository
  pod 'UniversalPassportReader', :git => 'https://github.com/aayushkumar20/NFC_Reader_iOS.git', :tag => 'v1.0.0'
end
```
Run `pod install` in the terminal to retrieve and configure the package bundle.

### Method 3: Manual XCFramework Integration
1. Download the compiled `UniversalPassportReader.xcframework` archive from the latest GitHub Release.
2. Drag `UniversalPassportReader.xcframework` into your project target's **Frameworks, Libraries, and Embedded Content** section.
3. Choose **Embed & Sign**.

---

### Platform Permissions & Capabilities
Enable the **Near Field Communication Tag Reading** capability under project signing options and add the following keys to your application target's `Info.plist`:

```xml
<key>NSCameraUsageDescription</key>
<string>We need camera access to OCR scan the document's MRZ details.</string>

<key>NFCReaderUsageDescription</key>
<string>We need NFC access to scan the identity chip inside the card.</string>

<key>com.apple.developer.nfc.readersession.iso7816.select-identifiers</key>
<array>
    <string>A0000002471001</string>
    <string>A0000002472001</string>
</array>
```

---

## 📜 Standard References

* **ICAO Doc 9303 Part 11**: Specifies security protocols, BAC mutual authentication handshake, KDF, and session keys derivation parameters.
* **ISO 7816-4**: Defines commands for smart card operations (`SELECT FILE`, `READ BINARY`) and standard secure messaging wrappers.
* **ISO 9797-1**: Specifies message authentication check calculations (Retail MAC / MAC Algorithm 3).
