extension IETF.RFC.`5480` {
    @frozen public struct PublicKey: Hashable, Sendable {
        public let algorithm: IETF.RFC.`5480`.Algorithm

        public let curve: IETF.RFC.`5480`.Curve

        public let point: IETF.RFC.`5480`.ECPoint

        public init(algorithm: IETF.RFC.`5480`.Algorithm, curve: IETF.RFC.`5480`.Curve, point: IETF.RFC.`5480`.ECPoint) {
            self.algorithm = algorithm
            self.curve = curve
            self.point = point
        }
    }
}
