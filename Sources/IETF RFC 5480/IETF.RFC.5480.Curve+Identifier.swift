public import ISO_8824

extension IETF.RFC.`5480`.Curve {
    public var objectIdentifier: ISO.`8824`.ObjectIdentifier {
        switch self {
        case .secp192r1: [1, 2, 840, 10_045, 3, 1, 1]
        case .sect163k1: [1, 3, 132, 0, 1]
        case .sect163r2: [1, 3, 132, 0, 15]
        case .secp224r1: [1, 3, 132, 0, 33]
        case .sect233k1: [1, 3, 132, 0, 26]
        case .sect233r1: [1, 3, 132, 0, 27]
        case .secp256r1: [1, 2, 840, 10_045, 3, 1, 7]
        case .sect283k1: [1, 3, 132, 0, 16]
        case .sect283r1: [1, 3, 132, 0, 17]
        case .secp384r1: [1, 3, 132, 0, 34]
        case .sect409k1: [1, 3, 132, 0, 36]
        case .sect409r1: [1, 3, 132, 0, 37]
        case .secp521r1: [1, 3, 132, 0, 35]
        case .sect571k1: [1, 3, 132, 0, 38]
        case .sect571r1: [1, 3, 132, 0, 39]
        }
    }

    public var coordinateOctets: Int {
        switch self {
        case .sect163k1, .sect163r2: 21
        case .secp192r1: 24
        case .secp224r1: 28
        case .sect233k1, .sect233r1: 30
        case .secp256r1: 32
        case .sect283k1, .sect283r1: 36
        case .secp384r1: 48
        case .sect409k1, .sect409r1: 52
        case .secp521r1: 66
        case .sect571k1, .sect571r1: 72
        }
    }

    public init(_ objectIdentifier: ISO.`8824`.ObjectIdentifier) throws(ISO.`8824`.Error) {
        guard let curve = Self.allCases.first(where: { $0.objectIdentifier == objectIdentifier }) else {
            throw ISO.`8824`.Error.invalidASN1Object(reason: "\(objectIdentifier) is not a named curve of RFC 5480")
        }
        self = curve
    }
}
