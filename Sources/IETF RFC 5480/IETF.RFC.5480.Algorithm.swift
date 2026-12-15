extension IETF.RFC.`5480` {
    @frozen public enum Algorithm: Hashable, Sendable, CaseIterable {
        case ecPublicKey
        case ecDH
        case ecMQV
    }
}
