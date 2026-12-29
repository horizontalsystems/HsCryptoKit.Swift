import CryptoKit
@testable import HsCryptoKit
import HsExtensions
import XCTest

final class SecureBytesTests: XCTestCase {
    private let privateKeys: [Data] = (0 ..< 8).map { HsCryptoKit.Crypto.sha256(Data([$0])) }
    private let messageHash = HsCryptoKit.Crypto.sha256("message".data(using: .utf8)!)

    private func secure(_ data: Data) -> SecureBytes {
        data.withUnsafeBytes { SecureBytes(copying: $0) }
    }

    private func data(_ bytes: SecureBytes) -> Data {
        bytes.withUnsafeBytes { Data($0) }
    }

    func testWipesBufferOnDeinit() {
        var bytesBeforeRelease: [UInt8]?

        do {
            let bytes = SecureBytes(count: 64) { pointer, count in
                bytesBeforeRelease = [UInt8](UnsafeRawBufferPointer(start: pointer, count: count))
                pointer.deallocate()
            }
            bytes.withUnsafeMutableBytes { $0.initializeMemory(as: UInt8.self, repeating: 0xAB) }

            XCTAssertEqual(data(bytes), Data(repeating: 0xAB, count: 64))
        }

        XCTAssertEqual(bytesBeforeRelease, [UInt8](repeating: 0, count: 64))
    }

    func testCopyingAndZeroInit() {
        let source = Data([1, 2, 3, 4, 5])

        XCTAssertEqual(data(secure(source)), source)
        XCTAssertEqual(data(SecureBytes(count: 5)), Data(repeating: 0, count: 5))
        XCTAssertEqual(SecureBytes(count: 0).count, 0)
    }

    func testHmacSha512() {
        let message = "0001020304050607".hs.hexData!
        let key = "Bitcoin seed".data(using: .ascii)!

        XCTAssertEqual(data(HsCryptoKit.Crypto.hmacSha512(secure(message), key: secure(key))), HsCryptoKit.Crypto.hmacSha512(message, key: key))
    }

    func testDeriveKey() {
        let password = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".data(using: .utf8)!
        let salt = "mnemonicTREZOR".data(using: .utf8)!
        let expected = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04".hs.hexData!

        let derived = HsCryptoKit.Crypto.deriveKey(password: secure(password), salt: secure(salt)).map { data($0) }

        XCTAssertEqual(derived, expected)
        XCTAssertEqual(derived, HsCryptoKit.Crypto.deriveKey(password: password, salt: salt))
    }

    func testPublicKey() throws {
        for privateKey in privateKeys {
            for compressed in [true, false] {
                XCTAssertEqual(
                    try HsCryptoKit.Crypto.publicKey(privateKey: secure(privateKey), compressed: compressed),
                    HsCryptoKit.Crypto.publicKey(privateKey: privateKey, compressed: compressed)
                )
            }
        }

        XCTAssertThrowsError(try HsCryptoKit.Crypto.publicKey(privateKey: SecureBytes(count: 32), compressed: true))
    }

    func testSign() throws {
        for privateKey in privateKeys {
            for compact in [true, false] {
                XCTAssertEqual(
                    try HsCryptoKit.Crypto.sign(data: messageHash, privateKey: secure(privateKey), compact: compact),
                    try HsCryptoKit.Crypto.sign(data: messageHash, privateKey: privateKey, compact: compact)
                )
            }
        }
    }

    func testEllipticSign() throws {
        for privateKey in privateKeys {
            XCTAssertEqual(
                try HsCryptoKit.Crypto.ellipticSign(messageHash, privateKey: secure(privateKey)),
                try HsCryptoKit.Crypto.ellipticSign(messageHash, privateKey: privateKey)
            )
        }
    }

    func testSchnorrSign() throws {
        var tweakedWithNegation = 0

        for privateKey in privateKeys {
            let publicKey = HsCryptoKit.Crypto.publicKey(privateKey: privateKey, compressed: true)
            tweakedWithNegation += publicKey[0] == 3 ? 1 : 0

            XCTAssertEqual(
                data(try SchnorrHelper.tweakedPrivateKey(privateKey: secure(privateKey), publicKey: publicKey)),
                try SchnorrHelper.tweakedPrivateKey(privateKey: privateKey, publicKey: publicKey)
            )
            XCTAssertEqual(
                try SchnorrHelper.sign(data: messageHash, privateKey: secure(privateKey), publicKey: publicKey),
                try SchnorrHelper.sign(data: messageHash, privateKey: privateKey, publicKey: publicKey)
            )
        }

        // both parities of the internal key must be covered
        XCTAssertGreaterThan(tweakedWithNegation, 0)
        XCTAssertLessThan(tweakedWithNegation, privateKeys.count)
    }

    func testSchnorrSignRejectsForeignPublicKey() {
        let foreignPublicKeys = privateKeys.dropFirst().map { HsCryptoKit.Crypto.publicKey(privateKey: $0, compressed: true) }

        for publicKey in foreignPublicKeys {
            XCTAssertThrowsError(try SchnorrHelper.tweakedPrivateKey(privateKey: secure(privateKeys[0]), publicKey: publicKey))
            XCTAssertThrowsError(try SchnorrHelper.sign(data: messageHash, privateKey: secure(privateKeys[0]), publicKey: publicKey))
        }
    }

    func testSchnorrSignWithPublicKeySlice() throws {
        let privateKey = privateKeys[0]
        let publicKey = HsCryptoKit.Crypto.publicKey(privateKey: privateKey, compressed: true)
        let slice = (Data(repeating: 0xFF, count: 7) + publicKey).dropFirst(7)

        XCTAssertNotEqual(slice.startIndex, 0)
        XCTAssertEqual(
            try SchnorrHelper.sign(data: messageHash, privateKey: secure(privateKey), publicKey: slice),
            try SchnorrHelper.sign(data: messageHash, privateKey: privateKey, publicKey: publicKey)
        )
        XCTAssertThrowsError(try SchnorrHelper.sign(data: messageHash, privateKey: secure(privateKey), publicKey: publicKey.prefix(32)))
    }

    func testDeriveKeyRejectsInvalidParameters() {
        let password = secure(Data("password".utf8))
        let salt = secure(Data("salt".utf8))

        XCTAssertNil(HsCryptoKit.Crypto.deriveKey(password: password, salt: salt, iterations: -1))
        XCTAssertNil(HsCryptoKit.Crypto.deriveKey(password: password, salt: salt, iterations: 0))
        XCTAssertNil(HsCryptoKit.Crypto.deriveKey(password: password, salt: salt, keyLength: -1))
    }

    func testApplyParameters() throws {
        let parent = privateKeys[0]
        let child = privateKeys[1]

        for curve in [DerivationCurve.secp256k1, .ed25519] {
            XCTAssertEqual(
                data(try curve.applyParameters(parentPrivateKey: secure(parent), childKey: secure(child))),
                try curve.applyParameters(parentPrivateKey: parent, childKey: child)
            )
        }
    }

    // RFC 8032, 7.1, TEST 1
    func testEd25519() throws {
        let privateKey = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".hs.hexData!
        let expectedPublicKey = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".hs.hexData!
        let message = "message".data(using: .utf8)!

        let publicKey = try HsCryptoKit.Crypto.Ed25519.publicKey(privateKey: secure(privateKey))
        let signature = try HsCryptoKit.Crypto.Ed25519.sign(data: message, privateKey: secure(privateKey))

        XCTAssertEqual(publicKey, expectedPublicKey)
        XCTAssertEqual(signature.count, 64)
        XCTAssertTrue(try Curve25519.Signing.PublicKey(rawRepresentation: publicKey).isValidSignature(signature, for: message))
    }
}
