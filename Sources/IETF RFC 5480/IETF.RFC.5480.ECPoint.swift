extension IETF.RFC.`5480` {
    @frozen public enum ECPoint: Hashable, Sendable {
        case uncompressed(x: [UInt8], y: [UInt8])
        case compressed(x: [UInt8], parity: IETF.RFC.`5480`.ECPoint.Parity)
    }
}
