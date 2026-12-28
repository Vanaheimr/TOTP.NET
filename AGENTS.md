# TOTP.NET

The standalone, zero-dependency .NET implementation of the Open Charging
Technology TOTP token format (v1.0) and HTTP authentication bindings (v1.0):
`TOTPGenerator`, `TOTPHashAlgorithm`, `TOTPAuthorization`, and `TOTPHTTPHeader`.

These are **not** RFC 6238 authenticator-app codes. Do not bring the derivation
in line with that RFC.

## Rules

- **The token derivation is frozen.** Deployed verifiers and printed QR codes
  depend on every byte of it. Modulo bias, hash-as-ring-buffer and epoch
  wraparound are part of the format: document them, never fix them.
- **Minimal runtime NuGet dependencies.** No Hermod, no Styx, no Newtonsoft.Json
  under `TOTP/` — only `BouncyCastle.Cryptography` as a temporary fallback for
  HMAC-SHA3 on platforms where .NET's native `HMACSHA3_*` is unsupported (e.g.
  macOS). Hermod- and Styx-specific adapters live in
  [Vanaheimr/Hermod](https://github.com/Vanaheimr/Hermod).
- **The specification decides, not this code.** It lives in
  [Whitepapers → TimeBasedOneTimePasswords](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords):
  `totp-token-format.md` (final) and `totp-http-authentication.md` (final).
- **Never edit `TOTPTests/TestVectors/*.json`.** They are generated in
  Whitepapers and mirrored here via
  [Vanaheimr/TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests).
- **Never `String.Trim()` or `Char.IsWhiteSpace()`** on a secret, alphabet or
  login: use `TOTPGenerator.TrimWhitespace` / `ContainsWhitespace`.
- **Tokens are compared in constant time**, across all three slots, always.
- **No secrets or tokens in `ToString()` or exception messages.**

## Build and test

```sh
dotnet test TOTP.slnx
```
