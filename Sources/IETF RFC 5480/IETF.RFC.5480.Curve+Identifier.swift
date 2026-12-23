public import ISO_8824_1

extension IETF.RFC.`5480`.Curve {
    static let oidSecp192r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 10_045, 3, 1, 1]

    static let oidSect163k1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 1]

    static let oidSect163r2: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 15]

    static let oidSecp224r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 33]

    static let oidSect233k1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 26]

    static let oidSect233r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 27]

    static let oidSecp256r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 10_045, 3, 1, 7]

    static let oidSect283k1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 16]

    static let oidSect283r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 17]

    static let oidSecp384r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 34]

    static let oidSect409k1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 36]

    static let oidSect409r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 37]

    static let oidSecp521r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 35]

    static let oidSect571k1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 38]

    static let oidSect571r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 0, 39]

    public var objectIdentifier: ISO.`8824`.`1`.ObjectIdentifier {
        switch self {
        case .secp192r1: Self.oidSecp192r1
        case .sect163k1: Self.oidSect163k1
        case .sect163r2: Self.oidSect163r2
        case .secp224r1: Self.oidSecp224r1
        case .sect233k1: Self.oidSect233k1
        case .sect233r1: Self.oidSect233r1
        case .secp256r1: Self.oidSecp256r1
        case .sect283k1: Self.oidSect283k1
        case .sect283r1: Self.oidSect283r1
        case .secp384r1: Self.oidSecp384r1
        case .sect409k1: Self.oidSect409k1
        case .sect409r1: Self.oidSect409r1
        case .secp521r1: Self.oidSecp521r1
        case .sect571k1: Self.oidSect571k1
        case .sect571r1: Self.oidSect571r1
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

    public init(_ objectIdentifier: ISO.`8824`.`1`.ObjectIdentifier) throws(ISO.`8824`.`1`.Error) {
        guard let curve = Self.allCases.first(where: { $0.objectIdentifier == objectIdentifier }) else {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "\(objectIdentifier) is not a named curve of RFC 5480")
        }
        self = curve
    }
}
