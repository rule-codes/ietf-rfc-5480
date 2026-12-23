public import ISO_8824_1

extension IETF.RFC.`5480`.Algorithm {
    static let oidEcPublicKey: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 10_045, 2, 1]

    static let oidEcDH: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 1, 12]

    static let oidEcMQV: ISO.`8824`.`1`.ObjectIdentifier = [1, 3, 132, 1, 13]

    public var objectIdentifier: ISO.`8824`.`1`.ObjectIdentifier {
        switch self {
        case .ecPublicKey: Self.oidEcPublicKey
        case .ecDH: Self.oidEcDH
        case .ecMQV: Self.oidEcMQV
        }
    }

    public init(_ objectIdentifier: ISO.`8824`.`1`.ObjectIdentifier) throws(ISO.`8824`.`1`.Error) {
        guard let algorithm = Self.allCases.first(where: { $0.objectIdentifier == objectIdentifier }) else {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "\(objectIdentifier) is not an elliptic-curve algorithm of RFC 5480")
        }
        self = algorithm
    }
}
