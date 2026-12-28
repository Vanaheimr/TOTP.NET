# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

**Token values are never a change.** The token format is frozen at v1.0 and is
verified against the vendored conformance vectors on every run.


## [Unreleased]

### Added

- Standalone zero-dependency .NET 11 library extracted from
  [Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod):
  - `TOTPGenerator` (`GenerateTOTP`, `GenerateTOTPs`, constant-time `VerifyTOTP`
    and `MatchesToken`, specification whitespace helpers, TLS v1.3 channel binding
    constants `TLSExporterLabel` / `TLSExporterLength`)
  - `TOTPHashAlgorithm` (`SHA256`, `SHA384`, `SHA512`) and `TOTPHashAlgorithmExtensions`
  - `TOTPAuthorization` / `TOTPCredentials` (strict RFC 9110 `Authorization: TOTP`
    formatting and parsing per HTTP authentication spec v1.0)
  - `TOTPHTTPHeader` / `TOTPHTTPHeaderType` (`TOTP: <0|1> <token>` header carrier)
- Vendored conformance test vectors and NUnit test suite (`TOTPTests`).
