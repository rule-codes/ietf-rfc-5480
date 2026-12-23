public import IETF_RFC_5280
public import ISO_8824_1
public import ISO_8825_1

extension IETF.RFC.`5480`.PublicKey {
    public init(_ info: IETF.RFC.`5280`.SubjectPublicKeyInfo) throws(ISO.`8824`.`1`.Error) {
        let algorithm = try IETF.RFC.`5480`.Algorithm(info.algorithm.algorithm)
        guard let parameters = info.algorithm.parameters else {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "An elliptic-curve key names its curve in ECParameters")
        }
        let curve = try IETF.RFC.`5480`.Curve(ISO.`8824`.`1`.ObjectIdentifier(asn1Any: parameters))
        guard info.subjectPublicKey.paddingBits == 0 else {
            throw ISO.`8824`.`1`.Error.invalidASN1Object(reason: "An ECPoint fills whole octets of the subjectPublicKey")
        }
        let point = try IETF.RFC.`5480`.ECPoint(octets: info.subjectPublicKey.bytes, curve: curve)
        self.init(algorithm: algorithm, curve: curve, point: point)
    }

    public func subjectPublicKeyInfo() throws(ISO.`8824`.`1`.Error) -> IETF.RFC.`5280`.SubjectPublicKeyInfo {
        IETF.RFC.`5280`.SubjectPublicKeyInfo(
            algorithm: IETF.RFC.`5280`.AlgorithmIdentifier(
                algorithm: algorithm.objectIdentifier,
                parameters: try ISO.`8825`.`1`.`Any`(erasing: curve.objectIdentifier)
            ),
            subjectPublicKey: try ISO.`8824`.`1`.BitString(bytes: ArraySlice(point.octets))
        )
    }
}

extension IETF.RFC.`5480`.PublicKey: ISO.`8825`.`1`.DER.ImplicitlyTaggable {
    public static var defaultIdentifier: ISO.`8824`.`1`.Identifier {
        .sequence
    }

    public init(derEncoded node: ISO.`8825`.`1`.Node, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try self.init(IETF.RFC.`5280`.SubjectPublicKeyInfo(derEncoded: node, withIdentifier: identifier))
    }

    public func serialize(into coder: inout ISO.`8825`.`1`.DER.Serializer, withIdentifier identifier: ISO.`8824`.`1`.Identifier) throws(ISO.`8824`.`1`.Error) {
        try subjectPublicKeyInfo().serialize(into: &coder, withIdentifier: identifier)
    }
}
