# Time-based One-Time Passwords (TOTPs) for C# / .NET

[![CI](https://github.com/Vanaheimr/TOTP.NET/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/TOTP.NET/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/TOTP.NET/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/TOTP.NET/actions/workflows/nightly.yml)

TOTP.NET (`org.GraphDefined.Vanaheimr.TOTP`) is a standalone, zero-dependency
.NET library implementing the **Open Charging Technology TOTP token format**
(v1.0) and **HTTP Authentication** bindings (v1.0).

Extracted from [Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod) so
consumers needing TOTP generation, verification, `Authorization: TOTP` or
`TOTP` request headers can depend on this tiny package without pulling in
Hermod or Styx.

> **The token format is frozen and independently specified.**
> [TOTP.ts](https://github.com/Vanaheimr/TOTP.TS) (TypeScript),
> [TOTP.rs](https://github.com/Vanaheimr/TOTP.RS) (Rust) and
> [TOTP.py](https://github.com/Vanaheimr/TOTP.PY) (Python) derive
> byte-identical tokens. The written specifications and their normative
> test-vector annex live in
> [OpenChargingTechnology/Whitepapers → TimeBasedOneTimePasswords](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords),
> and all implementations are held to that annex by the conformance suite
> [Vanaheimr/TOTPConformanceTests](https://github.com/Vanaheimr/TOTPConformanceTests).
> The format was developed for **OCPP v2.1** (use case C25 *"TOTP algorithm,
> version 1"*).
>
> These are **not** the codes of an authenticator app (RFC 6238).

## Usage

```csharp
using org.GraphDefined.Vanaheimr.TOTP;

// Defaults: 30s validity, 12 characters, Base62, HMAC-SHA256.
var (previous, current, next, remainingTime, endTime)
    = TOTPGenerator.GenerateTOTPs("secure!Charging!");

// Constant-time verification (±1 slot window, optional TLS channel binding).
var valid = TOTPGenerator.VerifyTOTP(current, "secure!Charging!");

// Authorization: TOTP header (RFC 9110 auth-params, spec section 5).
var header = TOTPAuthorization.Format("chargingstation-0001", current);
var creds  = TOTPAuthorization.Parse(header);

// Standalone TOTP request header (spec section 6).
var totpHeader = TOTPHTTPHeader.Parse($"0 {current}");
```

## Layout

| Path | Contents |
| --- | --- |
| `TOTP/TOTPGenerator.cs` | Token derivation (`GenerateTOTP`, `GenerateTOTPs`), constant-time `VerifyTOTP`, spec whitespace helpers, TLS v1.3 channel binding constants |
| `TOTP/TOTPHashAlgorithm.cs` | `SHA256`, `SHA384`, `SHA512`, lenient parsing and canonical names |
| `TOTP/TOTPAuthorization.cs` | Strict RFC 9110 `Authorization: TOTP` formatting & parsing (`TOTPCredentials`, `TOTPAuthorization`) |
| `TOTP/TOTPHTTPHeader.cs` | Standalone `TOTP: <0|1> <token>` header carrier (`TOTPHTTPHeader`, `TOTPHTTPHeaderType`) |
| `TOTPTests/` | Vendored conformance vectors (`TestVectors/`) and NUnit tests |

Hermod- and Styx-specific integration (`TOTPConfig` JSON serialization,
`HTTPTOTPAuthentication` `IHTTPAuthentication` adapter, `Timestamp.Now`
time-travel wrapper, OCPP URL templates, WebSocket/HTTP3/Proxy/SSH integration)
remains in [Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod).

## Development

```sh
dotnet test TOTP.slnx
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
