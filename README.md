# Time-based One-Time Passwords (TOTPs) for C# / .NET

[![CI](https://github.com/Vanaheimr/TOTP.NET/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/TOTP.NET/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/TOTP.NET/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/TOTP.NET/actions/workflows/nightly.yml)

TOTP.NET (`org.GraphDefined.Vanaheimr.TOTP`) is a standalone .NET library
implementing the **Open Charging Technology TOTP token format** (v1.0) and
**HTTP Authentication** bindings (v1.0), supporting HMAC-SHA256/384/512 and
HMAC-SHA3-256/384/512.

Extracted from [Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod) so
consumers needing TOTP generation, verification, `Authorization: TOTP`,
standalone `TOTP` request headers or OCPP URL template expansion can depend
on this lightweight package without pulling in Hermod or Styx. It uses .NET's
native `HMACSHA3_*` where supported (Windows 11, Linux/OpenSSL 3+) and falls
back temporarily to `BouncyCastle.Cryptography` on platforms without OS SHA-3
support (e.g. macOS).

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
var rawHeader  = TOTPHTTPHeader.Format(TOTPHTTPHeaderType.RAW, current);
var totpHeader = TOTPHTTPHeader.Parse(rawHeader);

// OCPP / dynamic QR code URL template expansion.
var url = TOTPGenerator.ProcessURLTemplate(
              "https://qr.example.com/{chargingstationid}/{evse}/{TOTP}",
              current,
              ChargingStationId: "CS1000",
              EVSEId:            "1"
          );
```

## Layout

| Path | Contents |
| --- | --- |
| `TOTP/TOTPGenerator.cs` | Token derivation (`GenerateTOTP`, `GenerateTOTPs`), constant-time `VerifyTOTP`, `ProcessURLTemplate`, spec whitespace helpers, TLS v1.3 channel binding constants |
| `TOTP/TOTPHashAlgorithm.cs` | `SHA256`, `SHA384`, `SHA512`, `SHA3_256`, `SHA3_384`, `SHA3_512` (native .NET with BouncyCastle fallback for macOS), lenient parsing and canonical names |
| `TOTP/TOTPAuthorization.cs` | Strict RFC 9110 `Authorization: TOTP` formatting & parsing (`TOTPCredentials`, `TOTPAuthorization`) |
| `TOTP/TOTPHTTPHeader.cs` | Standalone `TOTP: <0|1> <token>` header formatting & parsing (`TOTPHTTPHeader`, `TOTPHTTPHeaderType`) |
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
