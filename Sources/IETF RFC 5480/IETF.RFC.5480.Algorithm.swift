extension IETF.RFC.`5480` {
    @frozen public enum Algorithm: Hashable, CaseIterable {
        case ecPublicKey
        case ecDH
        case ecMQV
    }
}
