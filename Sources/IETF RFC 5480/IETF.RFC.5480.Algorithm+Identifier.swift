public import ISO_8824

extension IETF.RFC.`5480`.Algorithm {
    public var objectIdentifier: ISO.`8824`.ObjectIdentifier {
        switch self {
        case .ecPublicKey: [1, 2, 840, 10_045, 2, 1]
        case .ecDH: [1, 3, 132, 1, 12]
        case .ecMQV: [1, 3, 132, 1, 13]
        }
    }

    public init(_ objectIdentifier: ISO.`8824`.ObjectIdentifier) throws(ISO.`8824`.Error) {
        guard let algorithm = Self.allCases.first(where: { $0.objectIdentifier == objectIdentifier }) else {
            throw ISO.`8824`.Error.invalidASN1Object(reason: "\(objectIdentifier) is not an elliptic-curve algorithm of RFC 5480")
        }
        self = algorithm
    }
}
