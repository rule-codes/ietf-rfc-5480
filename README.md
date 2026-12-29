# ietf-rfc-5480

An independent implementation of IETF RFC 5480. Not affiliated with, endorsed by or certified by the IETF.

Use this package when you need an elliptic-curve public key from a certificate, as RFC 5480 defines it: id-ecPublicKey, the named curve and the ECPoint.

Class: standard.

Licence: AGPL 3.0 only, or the [commercial licence](https://rule.codes/licence), from €2,000 a year.

## Install

- `.package(url: "https://github.com/rule-codes/ietf-rfc-5480", branch: "main")`
- `.product(name: "IETF RFC 5480", package: "ietf-rfc-5480")`

Module `Either` here has the same name as the one of pointfreeco/swift-prelude; to use both, write:

`.product(name: "Either", package: "swift-prelude", moduleAliases: ["Either": "PointFreeEither"])`

Module `Tagged` here has the same name as the one of pointfreeco/swift-tagged; to use both, write:

`.product(name: "Tagged", package: "swift-tagged", moduleAliases: ["Tagged": "PointFreeTagged"])`

## Products

- `IETF RFC 5480` (library)

## Platforms

- macOS 27
- iOS 27
- tvOS 27
- watchOS 27
- visionOS 27

## Interface

### IETF_RFC_5480

- `IETF.RFC.5480` (enum)
- `IETF.RFC.5480.Algorithm` (enum)
- `IETF.RFC.5480.Curve` (enum)
- `IETF.RFC.5480.ECPoint` (enum)
- `IETF.RFC.5480.ECPoint.Parity` (enum)
- `IETF.RFC.5480.PublicKey` (struct)
