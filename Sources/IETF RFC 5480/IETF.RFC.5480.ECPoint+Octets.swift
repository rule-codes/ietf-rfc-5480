public import ISO_8824_1

extension IETF.RFC.`5480`.ECPoint {
    public init(octets: some Swift.Collection<UInt8>, curve: IETF.RFC.`5480`.Curve) throws(ISO.`8824`.`1`.Error) {
        let size = curve.coordinateOctets
        let coordinates = octets.dropFirst()
        let count = coordinates.count
        switch (octets.first, count) {
        case (0x04, 2 * size):
            self = .uncompressed(x: Array(coordinates.prefix(count / 2)), y: Array(coordinates.dropFirst(count / 2)))

        case (0x02, size):
            self = .compressed(x: Array(coordinates), parity: .even)

        case (0x03, size):
            self = .compressed(x: Array(coordinates), parity: .odd)

        case (0x02, _), (0x03, _), (0x04, _):
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "An ECPoint on \(curve) has coordinates of \(size) octets each")

        default:
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "An ECPoint starts with 0x02, 0x03 or 0x04")
        }
    }

    public init(octets: some Swift.Collection<UInt8>) throws(ISO.`8824`.`1`.Error) {
        let coordinates = octets.dropFirst()
        switch octets.first {
        case 0x04 where !coordinates.isEmpty && coordinates.count.isMultiple(of: 2):
            let size = coordinates.count / 2
            self = .uncompressed(x: Array(coordinates.prefix(size)), y: Array(coordinates.dropFirst(size)))

        case 0x02 where !coordinates.isEmpty:
            self = .compressed(x: Array(coordinates), parity: .even)

        case 0x03 where !coordinates.isEmpty:
            self = .compressed(x: Array(coordinates), parity: .odd)

        default:
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "An ECPoint is 0x04 with two coordinates of one size, or 0x02 or 0x03 with one")
        }
    }

    public var octets: [UInt8] {
        switch self {
        case .uncompressed(let x, let y): [0x04] + x + y
        case .compressed(let x, .even): [0x02] + x
        case .compressed(let x, .odd): [0x03] + x
        }
    }
}
