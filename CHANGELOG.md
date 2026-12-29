# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

**Token values are never a change.** The token format is frozen at v1.0 and is
verified against the vendored conformance vectors on every run.


## [Unreleased]

## [0.1.0] - 2026-12-29

### Added

- Standalone .NET 11 library extracted from
  [Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod):
  - `TOTPGenerator` (`GenerateTOTP`, `GenerateTOTPs`, constant-time `VerifyTOTP`
    and `MatchesToken`, `ProcessURLTemplate`, specification whitespace helpers,
    TLS v1.3 channel binding constants `TLSExporterLabel` / `TLSExporterLength`,
    `CryptographicOperations.ZeroMemory` on intermediate secret and hash buffers)
  - `TOTPHashAlgorithm` (`SHA256`, `SHA384`, `SHA512`, `SHA3_256`, `SHA3_384`,
    `SHA3_512`) and `TOTPHashAlgorithmExtensions` (using native .NET `HMACSHA3_*`
    where supported and falling back to `BouncyCastle.Cryptography` on platforms
    without OS SHA-3 support such as macOS)
  - `TOTPAuthorization` / `TOTPCredentials` (strict RFC 9110 `Authorization: TOTP`
    formatting and parsing per HTTP authentication spec v1.0)
  - `TOTPHTTPHeader` / `TOTPHTTPHeaderType` (`TOTP: <0|1> <token>` formatting
    and parsing per HTTP authentication spec section 6)
- Vendored conformance test vectors (including §6 `TOTP` request headers and
  SHA-3 vectors) and NUnit test suite (`TOTPTests`).
