import IETF_RFC_5280
import ISO_8824_1
import ISO_8825_1
import Testing

@testable import IETF_RFC_5480

enum `IETF.RFC.5480 Tests` {}

extension `IETF.RFC.5480 Tests` {
    @Suite struct `PublicKey` {}
    @Suite struct `ECPoint` {}
    @Suite struct `Curve` {}
}

func octets(_ hex: String) -> [UInt8] {
    var result: [UInt8] = []
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        if let octet = UInt8(hex[index..<next], radix: 16) { result.append(octet) }
        index = next
    }
    return result
}

func der<Value: ISO.`8825`.`1`.DER.Serializable>(_ value: Value) throws(Value.ASN1Failure) -> [UInt8] {
    var serializer = ISO.`8825`.`1`.DER.Serializer()
    try serializer.serialize(value)
    return serializer.serializedBytes
}

let p256X = octets("d864bcf333f0c7e820af255f692d1a4e40c3e063109d3ff5605a840f5e8c2655")
let p256Y = octets("ca2b93b994a8302c90898023dd2a8dabd6c88206544a76077a42bfb9da8eecd8")

let p256 = octets(
    "3059301306072a8648ce3d020106082a8648ce3d030107034200"
        + "04d864bcf333f0c7e820af255f692d1a4e40c3e063109d3ff5605a840f5e8c2655"
        + "ca2b93b994a8302c90898023dd2a8dabd6c88206544a76077a42bfb9da8eecd8"
)

let p256Compressed = octets(
    "3039301306072a8648ce3d020106082a8648ce3d03010703220002"
        + "d864bcf333f0c7e820af255f692d1a4e40c3e063109d3ff5605a840f5e8c2655"
)

let p384 = octets(
    "3076301006072a8648ce3d020106052b81040022036200"
        + "04eaaaff4fd9f16ae24a13ced7caf665239f0d1f190d7d90a053fe9eb6c734efb61e96d20460b3cf2137835eb27b8b9bad"
        + "9e2d1d8f3d069800fae3451cbd1638b8bf182cca3570f1d109f2c787d38fc6285b172dd5f197103577f8c6c3053541f0"
)

extension `IETF.RFC.5480 Tests`.`PublicKey` {
    @Test
    func `A P-256 key reads as id-ecPublicKey on secp256r1 with its coordinates`() throws {
        let key = try IETF.RFC.`5480`.PublicKey(derEncoded: p256)
        #expect(key.algorithm == .ecPublicKey)
        #expect(key.curve == .secp256r1)
        #expect(key.point == .uncompressed(x: p256X, y: p256Y))
        #expect(key.point.octets == [0x04] + p256X + p256Y)
        #expect(try der(key) == p256)
    }

    @Test
    func `A P-384 key reads on secp384r1 with 48-octet coordinates`() throws {
        let key = try IETF.RFC.`5480`.PublicKey(derEncoded: p384)
        #expect(key.curve == .secp384r1)
        guard case .uncompressed(let x, let y) = key.point else {
            Issue.record("expected an uncompressed point")
            return
        }
        #expect(x.count == 48)
        #expect(y.count == 48)
        #expect(try der(key) == p384)
    }

    @Test
    func `A compressed P-256 key keeps its parity`() throws {
        let key = try IETF.RFC.`5480`.PublicKey(derEncoded: p256Compressed)
        #expect(key.point == .compressed(x: p256X, parity: .even))
        #expect(try der(key) == p256Compressed)
    }

    @Test(arguments: IETF.RFC.`5480`.Algorithm.allCases)
    func `Each algorithm writes and reads back`(algorithm: IETF.RFC.`5480`.Algorithm) throws {
        let key = IETF.RFC.`5480`.PublicKey(algorithm: algorithm, curve: .secp256r1, point: .uncompressed(x: p256X, y: p256Y))
        #expect(try IETF.RFC.`5480`.PublicKey(derEncoded: der(key)) == key)
    }

    @Test
    func `A key without ECParameters is refused`() throws {
        let info = IETF.RFC.`5280`.SubjectPublicKeyInfo(
            algorithm: IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: IETF.RFC.`5480`.Algorithm.ecPublicKey.objectIdentifier),
            subjectPublicKey: try ISO.`8824`.`1`.BitString(bytes: ([0x04] + p256X + p256Y)[...])
        )
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`5480`.PublicKey(info) }
    }

    @Test
    func `A key with implicitCurve is refused`() throws {
        let info = IETF.RFC.`5280`.SubjectPublicKeyInfo(
            algorithm: IETF.RFC.`5280`.AlgorithmIdentifier(
                algorithm: IETF.RFC.`5480`.Algorithm.ecPublicKey.objectIdentifier,
                parameters: try ISO.`8825`.`1`.`Any`(erasing: ISO.`8824`.`1`.Null())
            ),
            subjectPublicKey: try ISO.`8824`.`1`.BitString(bytes: ([0x04] + p256X + p256Y)[...])
        )
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`5480`.PublicKey(info) }
    }

    @Test
    func `A key whose point leaves bits of its last octet unused is refused`() throws {
        let info = IETF.RFC.`5280`.SubjectPublicKeyInfo(
            algorithm: IETF.RFC.`5280`.AlgorithmIdentifier(
                algorithm: IETF.RFC.`5480`.Algorithm.ecPublicKey.objectIdentifier,
                parameters: try ISO.`8825`.`1`.`Any`(erasing: IETF.RFC.`5480`.Curve.secp256r1.objectIdentifier)
            ),
            subjectPublicKey: try ISO.`8824`.`1`.BitString(bytes: ([0x04] + p256X + p256Y)[...], paddingBits: 1)
        )
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`5480`.PublicKey(info) }
    }

    @Test
    func `An RSA key is refused`() throws {
        let info = IETF.RFC.`5280`.SubjectPublicKeyInfo(
            algorithm: IETF.RFC.`5280`.AlgorithmIdentifier(algorithm: [1, 2, 840, 113_549, 1, 1, 1]),
            subjectPublicKey: try ISO.`8824`.`1`.BitString(bytes: [0x30, 0x00][...])
        )
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`5480`.PublicKey(info) }
    }
}

extension `IETF.RFC.5480 Tests`.`ECPoint` {
    @Test
    func `A point reads without its curve, as in the publicKey of a PKCS 8 private key`() throws {
        #expect(try IETF.RFC.`5480`.ECPoint(octets: [0x04] + p256X + p256Y) == .uncompressed(x: p256X, y: p256Y))
        #expect(try IETF.RFC.`5480`.ECPoint(octets: [0x02] + p256X) == .compressed(x: p256X, parity: .even))
        #expect(try IETF.RFC.`5480`.ECPoint(octets: [0x03] + p256X) == .compressed(x: p256X, parity: .odd))
    }

    @Test
    func `A point without its curve is refused when it is not an ECPoint`() {
        for encoding in [[UInt8](), [0x04], [0x04, 0x01, 0x02, 0x03], [0x05, 0x01]] {
            #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`5480`.ECPoint(octets: encoding) }
        }
    }

    @Test
    func `The hybrid form and other first octets are refused`() {
        for first: UInt8 in [0x00, 0x01, 0x05, 0x06, 0x07] {
            #expect(throws: ISO.`8824`.`1`.Error.self) {
                try IETF.RFC.`5480`.ECPoint(octets: [first] + p256X + p256Y, curve: .secp256r1)
            }
        }
    }

    @Test
    func `A point of the wrong size for its curve is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`5480`.ECPoint(octets: [0x04] + p256X + p256Y, curve: .secp384r1)
        }
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`5480`.ECPoint(octets: [0x03] + p256X.dropLast(), curve: .secp256r1)
        }
        #expect(throws: ISO.`8824`.`1`.Error.self) {
            try IETF.RFC.`5480`.ECPoint(octets: [UInt8](), curve: .secp256r1)
        }
    }

    @Test
    func `An odd compressed point starts with 0x03`() throws {
        let point = try IETF.RFC.`5480`.ECPoint(octets: [0x03] + p256X, curve: .secp256r1)
        #expect(point == .compressed(x: p256X, parity: .odd))
        #expect(point.octets == [0x03] + p256X)
    }
}

extension `IETF.RFC.5480 Tests`.`Curve` {
    @Test
    func `secp256r1 and secp384r1 have the identifiers of the RFC`() throws {
        #expect(IETF.RFC.`5480`.Curve.secp256r1.objectIdentifier == [1, 2, 840, 10_045, 3, 1, 7])
        #expect(IETF.RFC.`5480`.Curve.secp384r1.objectIdentifier == [1, 3, 132, 0, 34])
        #expect(try der(IETF.RFC.`5480`.Curve.secp256r1.objectIdentifier) == octets("06082a8648ce3d030107"))
    }

    @Test(arguments: IETF.RFC.`5480`.Curve.allCases)
    func `Each curve reads back from its identifier`(curve: IETF.RFC.`5480`.Curve) throws {
        #expect(try IETF.RFC.`5480`.Curve(curve.objectIdentifier) == curve)
    }

    @Test
    func `The identifiers are distinct`() {
        let identifiers = IETF.RFC.`5480`.Curve.allCases.map(\.objectIdentifier)
        #expect(Set(identifiers).count == identifiers.count)
    }

    static let table: [(curve: IETF.RFC.`5480`.Curve, identifier: ISO.`8824`.`1`.ObjectIdentifier, size: Int)] = [
        (.secp192r1, [1, 2, 840, 10_045, 3, 1, 1], 24),
        (.sect163k1, [1, 3, 132, 0, 1], 21),
        (.sect163r2, [1, 3, 132, 0, 15], 21),
        (.secp224r1, [1, 3, 132, 0, 33], 28),
        (.sect233k1, [1, 3, 132, 0, 26], 30),
        (.sect233r1, [1, 3, 132, 0, 27], 30),
        (.secp256r1, [1, 2, 840, 10_045, 3, 1, 7], 32),
        (.sect283k1, [1, 3, 132, 0, 16], 36),
        (.sect283r1, [1, 3, 132, 0, 17], 36),
        (.secp384r1, [1, 3, 132, 0, 34], 48),
        (.sect409k1, [1, 3, 132, 0, 36], 52),
        (.sect409r1, [1, 3, 132, 0, 37], 52),
        (.secp521r1, [1, 3, 132, 0, 35], 66),
        (.sect571k1, [1, 3, 132, 0, 38], 72),
        (.sect571r1, [1, 3, 132, 0, 39], 72),
    ]

    @Test
    func `Each curve has the identifier of the RFC and coordinates of its field size`() {
        #expect(Self.table.map(\.curve) == IETF.RFC.`5480`.Curve.allCases)
        for row in Self.table {
            #expect(row.curve.objectIdentifier == row.identifier)
            #expect(row.curve.coordinateOctets == row.size)
        }
    }

    @Test(arguments: IETF.RFC.`5480`.Curve.allCases)
    func `A point of each curve is split in the middle and one octet more or less is refused`(curve: IETF.RFC.`5480`.Curve) throws {
        let (x, y) = ([UInt8](repeating: 1, count: curve.coordinateOctets), [UInt8](repeating: 2, count: curve.coordinateOctets))

        #expect(try IETF.RFC.`5480`.ECPoint(octets: [0x04] + x + y, curve: curve) == .uncompressed(x: x, y: y))
        #expect(try IETF.RFC.`5480`.ECPoint(octets: [0x02] + x, curve: curve) == .compressed(x: x, parity: .even))
        for encoding in [[0x04] + x + y + [0], [0x04] + x + y.dropLast(), [0x02] + x + [0], [0x02] + x.dropLast()] {
            #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`5480`.ECPoint(octets: encoding, curve: curve) }
        }
    }

    @Test
    func `An identifier that names no curve of the RFC is refused`() {
        #expect(throws: ISO.`8824`.`1`.Error.self) { try IETF.RFC.`5480`.Curve([1, 3, 132, 0, 2]) }
    }
}
