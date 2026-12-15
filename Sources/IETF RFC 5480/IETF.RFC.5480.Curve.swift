extension IETF.RFC.`5480` {
    @frozen public enum Curve: Hashable, Sendable, CaseIterable {
        case secp192r1
        case sect163k1
        case sect163r2
        case secp224r1
        case sect233k1
        case sect233r1
        case secp256r1
        case sect283k1
        case sect283r1
        case secp384r1
        case sect409k1
        case sect409r1
        case secp521r1
        case sect571k1
        case sect571r1
    }
}
