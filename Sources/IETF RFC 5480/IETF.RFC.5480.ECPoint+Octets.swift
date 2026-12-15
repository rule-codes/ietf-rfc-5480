public import ISO_8824

extension IETF.RFC.`5480`.ECPoint {
    public init(octets: some Swift.Collection<UInt8>, curve: IETF.RFC.`5480`.Curve) throws(ISO.`8824`.Error) {
        let size = curve.coordinateOctets
        let coordinates = Array(octets.dropFirst())
        switch (octets.first, coordinates.count) {
        case (0x04, 2 * size):
            self = .uncompressed(x: Array(coordinates[..<size]), y: Array(coordinates[size...]))

        case (0x02, size):
            self = .compressed(x: coordinates, parity: .even)

        case (0x03, size):
            self = .compressed(x: coordinates, parity: .odd)

        case (0x02, _), (0x03, _), (0x04, _):
            throw ISO.`8824`.Error.invalidASN1Object(reason: "An ECPoint on \(curve) has coordinates of \(size) octets each")

        default:
            throw ISO.`8824`.Error.invalidASN1Object(reason: "An ECPoint starts with 0x02, 0x03 or 0x04")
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
