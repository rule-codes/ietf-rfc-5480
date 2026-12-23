#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import IETF_RFC_5280
    import IETF_RFC_5480
    import ISO_8824_1
    import ISO_8825_1
    import Testing

    extension Allocations {
        static let x = [UInt8](repeating: 1, count: 32)

        static let y = [UInt8](repeating: 2, count: 32)

        static let point = IETF.RFC.`5480`.ECPoint.uncompressed(x: Self.x, y: Self.y)

        static let key = IETF.RFC.`5480`.PublicKey(algorithm: .ecPublicKey, curve: .secp256r1, point: Self.point)

        static let info: IETF.RFC.`5280`.SubjectPublicKeyInfo = {
            do throws(ISO.`8824`.`1`.Error) { return try Self.key.subjectPublicKeyInfo() } catch { fatalError("\(error)") }
        }()

        static let keyOctets: [UInt8] = [0x04] + Self.x + Self.y

        static let ecPublicKey: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 10_045, 2, 1]

        static let secp256r1: ISO.`8824`.`1`.ObjectIdentifier = [1, 2, 840, 10_045, 3, 1, 7]

        static let keyEncoded: [UInt8] = {
            var serializer = ISO.`8825`.`1`.DER.Serializer()
            do throws(ISO.`8824`.`1`.Error) { try serializer.serialize(Self.key) } catch { fatalError("\(error)") }
            return serializer.serializedBytes
        }()

        static let keyNode: ISO.`8825`.`1`.Node = {
            do throws(ISO.`8824`.`1`.Error) { return try ISO.`8825`.`1`.DER.parse(Self.keyEncoded) } catch { fatalError("\(error)") }
        }()

        @Test
        func `PublicKey.init(derEncoded:withIdentifier:) reads a key`() {
            Self.record("IETF.RFC.`5480`.PublicKey.init(derEncoded:withIdentifier:)", expected: 5) {
                do throws(ISO.`8824`.`1`.Error) { Benchmark.consume(try IETF.RFC.`5480`.PublicKey(derEncoded: Self.keyNode, withIdentifier: .sequence)) } catch {}
            }
        }

        @Test
        func `Algorithm.objectIdentifier returns a stored identifier`() {
            Self.record("IETF.RFC.`5480`.Algorithm.objectIdentifier", expected: 0) {
                Benchmark.consume(IETF.RFC.`5480`.Algorithm.ecPublicKey.objectIdentifier)
            }
        }

        @Test
        func `Curve.objectIdentifier returns a stored identifier`() {
            Self.record("IETF.RFC.`5480`.Curve.objectIdentifier", expected: 0) {
                Benchmark.consume(IETF.RFC.`5480`.Curve.secp256r1.objectIdentifier)
            }
        }

        @Test
        func `Algorithm.init(_:) reads an identifier`() {
            Self.record("IETF.RFC.`5480`.Algorithm.init(_:)", expected: 0) {
                do throws(ISO.`8824`.`1`.Error) { Benchmark.consume(try IETF.RFC.`5480`.Algorithm(Self.ecPublicKey)) } catch {}
            }
        }

        @Test
        func `Curve.init(_:) reads an identifier`() {
            Self.record("IETF.RFC.`5480`.Curve.init(_:)", expected: 0) {
                do throws(ISO.`8824`.`1`.Error) { Benchmark.consume(try IETF.RFC.`5480`.Curve(Self.secp256r1)) } catch {}
            }
        }

        @Test
        func `ECPoint.init(octets:curve:) reads a point`() {
            Self.record("IETF.RFC.`5480`.ECPoint.init(octets:curve:)", expected: 3) {
                do throws(ISO.`8824`.`1`.Error) { Benchmark.consume(try IETF.RFC.`5480`.ECPoint(octets: Self.keyOctets, curve: .secp256r1)) } catch {}
            }
        }

        @Test
        func `ECPoint.init(octets:) reads a point`() {
            Self.record("IETF.RFC.`5480`.ECPoint.init(octets:)", expected: 3) {
                do throws(ISO.`8824`.`1`.Error) { Benchmark.consume(try IETF.RFC.`5480`.ECPoint(octets: Self.keyOctets)) } catch {}
            }
        }

        @Test
        func `PublicKey.init(_:) reads a key`() {
            Self.record("IETF.RFC.`5480`.PublicKey.init(_:)", expected: 3) {
                do throws(ISO.`8824`.`1`.Error) { Benchmark.consume(try IETF.RFC.`5480`.PublicKey(Self.info)) } catch {}
            }
        }

        @Test
        func `PublicKey.subjectPublicKeyInfo() makes its info`() {
            Self.record("IETF.RFC.`5480`.PublicKey.subjectPublicKeyInfo()", expected: 4) {
                do throws(ISO.`8824`.`1`.Error) { Benchmark.consume(try Self.key.subjectPublicKeyInfo()) } catch {}
            }
        }

        @Test
        func `PublicKey.serialize(into:withIdentifier:) writes a key`() {
            Self.record("IETF.RFC.`5480`.PublicKey.serialize(into:withIdentifier:)", expected: 8) {
                var serializer = ISO.`8825`.`1`.DER.Serializer()
                do throws(ISO.`8824`.`1`.Error) { try Self.key.serialize(into: &serializer, withIdentifier: .sequence) } catch {}
                Benchmark.consume(serializer.serializedBytes)
            }
        }

        // CEILING: Nine in most runs and eight in some, with the same code and input.
        @Test
        func `PublicKey.init(derEncoded:) reads a key`() {
            Self.record("IETF.RFC.`5480`.PublicKey.init(derEncoded:)", expected: 9) {
                do throws(ISO.`8824`.`1`.Error) { Benchmark.consume(try IETF.RFC.`5480`.PublicKey(derEncoded: Self.keyEncoded)) } catch {}
            }
        }
    }
#endif
