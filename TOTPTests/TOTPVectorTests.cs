/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr TOTP.NET <https://github.com/Vanaheimr/TOTP.NET>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

using System.Text.Json;
using System.Text.Json.Serialization;

namespace org.GraphDefined.Vanaheimr.TOTP.Tests
{

    /// <summary>
    /// Runs TOTP.NET against the vendored conformance test vectors from
    /// OpenChargingTechnology/Whitepapers (TimeBasedOneTimePasswords/test-vectors/).
    /// </summary>
    [TestFixture]
    public class TOTPVectorTests
    {

        private const String ImplementationName = "hermod";

        private static readonly HashSet<String> Capabilities = [
            "tlsChannelBinding",
            "httpAuthentication",
            "httpTotpHeader"
        ];

        private static readonly JsonSerializerOptions JsonOptions = new () {
            PropertyNameCaseInsensitive = true
        };

        private static String VectorsDir
            => Path.Combine(TestContext.CurrentContext.TestDirectory, "TestVectors");

        private static T Load<T>(String FileName)
            => JsonSerializer.Deserialize<T>(
                   File.ReadAllText(Path.Combine(VectorsDir, FileName)),
                   JsonOptions
               ) ?? throw new InvalidOperationException($"Failed to parse {FileName}");

        public sealed record VectorInput(
            [property: JsonPropertyName("sharedSecret")]           String   SharedSecret,
            [property: JsonPropertyName("unixTimestampMillis")]    Int64    UnixTimestampMillis,
            [property: JsonPropertyName("validityTimeSeconds")]    Double?  ValidityTimeSeconds,
            [property: JsonPropertyName("totpLength")]             Double?  TotpLength,
            [property: JsonPropertyName("alphabet")]               String?  Alphabet,
            [property: JsonPropertyName("hashAlgorithm")]          String?  HashAlgorithm,
            [property: JsonPropertyName("tlsExporterMaterialHex")] String?  TlsExporterMaterialHex
        );

        public sealed record VectorExpected(
            [property: JsonPropertyName("previous")]             String  Previous,
            [property: JsonPropertyName("current")]              String  Current,
            [property: JsonPropertyName("next")]                 String  Next,
            [property: JsonPropertyName("remainingTimeSeconds")] Int64   RemainingTimeSeconds,
            [property: JsonPropertyName("endTimeUnixSeconds")]   Int64   EndTimeUnixSeconds
        );

        public sealed record GenerationVector(
            [property: JsonPropertyName("id")]       String          Id,
            [property: JsonPropertyName("input")]    VectorInput     Input,
            [property: JsonPropertyName("expected")] VectorExpected  Expected,
            [property: JsonPropertyName("requires")] List<String>?   Requires
        )
        {
            public override String ToString() => Id;
        }

        public sealed record InvalidInputVector(
            [property: JsonPropertyName("id")]              String         Id,
            [property: JsonPropertyName("input")]           VectorInput    Input,
            [property: JsonPropertyName("expectedError")]   String         ExpectedError,
            [property: JsonPropertyName("knownDeviations")] List<String>?  KnownDeviations,
            [property: JsonPropertyName("notApplicable")]   List<String>?  NotApplicable
        )
        {
            public override String ToString() => Id;
        }

        public sealed record VectorFile<T>(
            [property: JsonPropertyName("requires")] List<String>?  Requires,
            [property: JsonPropertyName("vectors")]  List<T>        Vectors
        );

        public sealed record Credentials(
            [property: JsonPropertyName("login")] String Login,
            [property: JsonPropertyName("totp")]  String Totp
        );

        public sealed record HeaderExpected(
            [property: JsonPropertyName("header")] String Header
        );

        public sealed record RoundTripVector(
            [property: JsonPropertyName("id")]       String          Id,
            [property: JsonPropertyName("input")]    Credentials     Input,
            [property: JsonPropertyName("expected")] HeaderExpected  Expected
        )
        {
            public override String ToString() => Id;
        }

        public sealed record ParseVector(
            [property: JsonPropertyName("id")]       String       Id,
            [property: JsonPropertyName("header")]   String       Header,
            [property: JsonPropertyName("expected")] Credentials  Expected
        )
        {
            public override String ToString() => Id;
        }

        public sealed record InvalidHeader(
            [property: JsonPropertyName("id")]     String Id,
            [property: JsonPropertyName("header")] String Header
        )
        {
            public override String ToString() => Id;
        }

        public sealed record InvalidAuthInput(
            [property: JsonPropertyName("id")]    String       Id,
            [property: JsonPropertyName("input")] Credentials  Input
        )
        {
            public override String ToString() => Id;
        }

        public sealed record HttpAuthFile(
            [property: JsonPropertyName("requires")]       List<String>?            Requires,
            [property: JsonPropertyName("vectors")]        List<RoundTripVector>    Vectors,
            [property: JsonPropertyName("parseVectors")]   List<ParseVector>        ParseVectors,
            [property: JsonPropertyName("invalidHeaders")] List<InvalidHeader>      InvalidHeaders,
            [property: JsonPropertyName("invalidInputs")]  List<InvalidAuthInput>?  InvalidInputs
        );

        public sealed record HeaderPair(
            [property: JsonPropertyName("type")]  Int32   Type,
            [property: JsonPropertyName("value")] String  Value
        );

        public sealed record HeaderRoundTripVector(
            [property: JsonPropertyName("id")]       String          Id,
            [property: JsonPropertyName("input")]    HeaderPair      Input,
            [property: JsonPropertyName("expected")] HeaderExpected  Expected
        )
        {
            public override String ToString() => Id;
        }

        public sealed record HeaderParseVector(
            [property: JsonPropertyName("id")]       String      Id,
            [property: JsonPropertyName("header")]   String      Header,
            [property: JsonPropertyName("expected")] HeaderPair  Expected
        )
        {
            public override String ToString() => Id;
        }

        public sealed record HeaderInvalidInput(
            [property: JsonPropertyName("id")]    String      Id,
            [property: JsonPropertyName("input")] HeaderPair  Input
        )
        {
            public override String ToString() => Id;
        }

        public sealed record HttpHeaderFile(
            [property: JsonPropertyName("requires")]       List<String>?                Requires,
            [property: JsonPropertyName("vectors")]        List<HeaderRoundTripVector>  Vectors,
            [property: JsonPropertyName("parseVectors")]   List<HeaderParseVector>      ParseVectors,
            [property: JsonPropertyName("invalidHeaders")] List<InvalidHeader>          InvalidHeaders,
            [property: JsonPropertyName("invalidInputs")]  List<HeaderInvalidInput>     InvalidInputs
        );

        public sealed record UrlTemplateParamsData(
            [property: JsonPropertyName("version")]            String? Version,
            [property: JsonPropertyName("chargingStationId")]  String? ChargingStationId,
            [property: JsonPropertyName("evseId")]             String? EvseId,
            [property: JsonPropertyName("connectorId")]        String? ConnectorId,
            [property: JsonPropertyName("evRoamingEVSEId")]    String? EvRoamingEVSEId
        );

        public sealed record UrlTemplateConfigData(
            [property: JsonPropertyName("sharedSecret")]   String  SharedSecret,
            [property: JsonPropertyName("validityTime")]   Double? ValidityTime,
            [property: JsonPropertyName("length")]         UInt32? Length,
            [property: JsonPropertyName("alphabet")]       String? Alphabet,
            [property: JsonPropertyName("hashAlgorithm")]  String? HashAlgorithm
        );

        public sealed record UrlTemplateVector(
            [property: JsonPropertyName("id")]         String                 Id,
            [property: JsonPropertyName("template")]   String                 Template,
            [property: JsonPropertyName("expected")]   String                 Expected,
            [property: JsonPropertyName("params")]     UrlTemplateParamsData  Params,
            [property: JsonPropertyName("config")]     UrlTemplateConfigData  Config,
            [property: JsonPropertyName("timestamp")]  Int64                  Timestamp
        )
        {
            public override String ToString() => Id;
        }

        public sealed record UrlTemplateFile(
            [property: JsonPropertyName("vectors")] List<UrlTemplateVector> Vectors
        );

        public static IEnumerable<GenerationVector> GenerationVectors()
            => Load<VectorFile<GenerationVector>>("totp-test-vectors.json").Vectors;

        public static IEnumerable<InvalidInputVector> InvalidInputVectors()
            => Load<VectorFile<InvalidInputVector>>("totp-invalid-inputs.json").Vectors;

        public static IEnumerable<RoundTripVector> HttpAuthRoundTripVectors()
            => Load<HttpAuthFile>("totp-http-auth-vectors.json").Vectors;

        public static IEnumerable<ParseVector> HttpAuthParseVectors()
            => Load<HttpAuthFile>("totp-http-auth-vectors.json").ParseVectors;

        public static IEnumerable<InvalidHeader> HttpAuthInvalidHeaders()
            => Load<HttpAuthFile>("totp-http-auth-vectors.json").InvalidHeaders;

        public static IEnumerable<InvalidAuthInput> HttpAuthInvalidInputs()
            => Load<HttpAuthFile>("totp-http-auth-vectors.json").InvalidInputs ?? [];

        public static IEnumerable<HeaderRoundTripVector> HttpHeaderRoundTripVectors()
            => Load<HttpHeaderFile>("totp-http-header-vectors.json").Vectors;

        public static IEnumerable<HeaderParseVector> HttpHeaderParseVectors()
            => Load<HttpHeaderFile>("totp-http-header-vectors.json").ParseVectors;

        public static IEnumerable<InvalidHeader> HttpHeaderInvalidHeaders()
            => Load<HttpHeaderFile>("totp-http-header-vectors.json").InvalidHeaders;

        public static IEnumerable<HeaderInvalidInput> HttpHeaderInvalidInputs()
            => Load<HttpHeaderFile>("totp-http-header-vectors.json").InvalidInputs;

        public static IEnumerable<UrlTemplateVector> UrlTemplateVectors()
            => Load<UrlTemplateFile>("totp-url-template-vectors.json").Vectors;

        public static IEnumerable<UrlTemplateVector> OcppV1Vectors()
            => Load<UrlTemplateFile>("totp-ocpp-v1-vectors.json").Vectors;

        [TestCaseSource(nameof(GenerationVectors))]
        public void GenerationVector_MatchesCanonicalExpected(GenerationVector Vector)
        {

            if (Vector.Requires is not null)
                Assert.That(Vector.Requires, Is.SubsetOf(Capabilities));

            var input     = Vector.Input;
            var timestamp = DateTimeOffset.FromUnixTimeMilliseconds(input.UnixTimestampMillis);

            TimeSpan? validityTime = input.ValidityTimeSeconds is Double v
                                         ? TimeSpan.FromSeconds(v)
                                         : null;

            UInt32? totpLength     = input.TotpLength is Double l
                                         ? (UInt32) l
                                         : null;

            TOTPHashAlgorithm? hashAlgorithm = null;
            if (input.HashAlgorithm is not null)
            {
                Assert.That(TOTPHashAlgorithmExtensions.TryParse(input.HashAlgorithm, out var parsed), Is.True);
                hashAlgorithm = parsed;
            }

            var exporter = input.TlsExporterMaterialHex is not null
                               ? Convert.FromHexString(input.TlsExporterMaterialHex)
                               : null;

            var (previous, current, next, remainingTime, endTime) =
                TOTPGenerator.GenerateTOTPs(input.SharedSecret, validityTime, totpLength, input.Alphabet, timestamp, exporter, hashAlgorithm);

            var (single, singleRemaining, singleEndTime) =
                TOTPGenerator.GenerateTOTP (input.SharedSecret, validityTime, totpLength, input.Alphabet, timestamp, exporter, hashAlgorithm);

            Assert.Multiple(() => {
                Assert.That(previous,                                  Is.EqualTo(Vector.Expected.Previous));
                Assert.That(current,                                   Is.EqualTo(Vector.Expected.Current));
                Assert.That(next,                                      Is.EqualTo(Vector.Expected.Next));
                Assert.That(single,                                    Is.EqualTo(Vector.Expected.Current));
                Assert.That((Int64) Math.Ceiling(remainingTime.TotalSeconds), Is.EqualTo(Vector.Expected.RemainingTimeSeconds));
                Assert.That(endTime.ToUnixTimeSeconds(),               Is.EqualTo(Vector.Expected.EndTimeUnixSeconds));
                Assert.That(singleRemaining,                           Is.EqualTo(remainingTime));
                Assert.That(singleEndTime,                             Is.EqualTo(endTime));
            });

        }

        [TestCaseSource(nameof(InvalidInputVectors))]
        public void InvalidInputVector_IsRejectedWithExpectedMessage(InvalidInputVector Vector)
        {

            if (Vector.NotApplicable?.Contains(ImplementationName) == true)
                Assert.Ignore("Not representable in the UInt32 API.");

            var input = Vector.Input;
            TOTPHashAlgorithm? hashAlgorithm = null;

            if (input.HashAlgorithm is not null)
            {
                if (!TOTPHashAlgorithmExtensions.TryParse(input.HashAlgorithm, out var parsed))
                    Assert.Pass("Rejected at parsing boundary.");
                hashAlgorithm = parsed;
            }

            var exporter = input.TlsExporterMaterialHex is not null
                               ? Convert.FromHexString(input.TlsExporterMaterialHex)
                               : null;

            var exception = Assert.Catch<Exception>(() =>
                TOTPGenerator.GenerateTOTPs(
                    input.SharedSecret,
                    input.ValidityTimeSeconds is Double v ? TimeSpan.FromSeconds(v) : null,
                    input.TotpLength          is Double l ? (UInt32) l              : null,
                    input.Alphabet,
                    DateTimeOffset.FromUnixTimeMilliseconds(input.UnixTimestampMillis),
                    exporter,
                    hashAlgorithm
                ));

            Assert.That(exception?.Message, Does.StartWith(Vector.ExpectedError));

        }

        [TestCaseSource(nameof(HttpAuthRoundTripVectors))]
        public void HttpAuthRoundTripVector_Matches(RoundTripVector Vector)
        {

            var header = TOTPAuthorization.Format(Vector.Input.Login, Vector.Input.Totp);
            var parsed = TOTPAuthorization.Parse(header);

            Assert.Multiple(() => {
                Assert.That(header,       Is.EqualTo(Vector.Expected.Header));
                Assert.That(parsed.Login, Is.EqualTo(Vector.Input.Login));
                Assert.That(parsed.TOTP,  Is.EqualTo(Vector.Input.Totp));
            });

        }

        [TestCaseSource(nameof(HttpAuthParseVectors))]
        public void HttpAuthParseVector_Matches(ParseVector Vector)
        {

            Assert.That(TOTPAuthorization.TryParse(Vector.Header, out var parsed), Is.True);

            Assert.Multiple(() => {
                Assert.That(parsed!.Login, Is.EqualTo(Vector.Expected.Login));
                Assert.That(parsed.TOTP,   Is.EqualTo(Vector.Expected.Totp));
            });

        }

        [TestCaseSource(nameof(HttpAuthInvalidHeaders))]
        public void HttpAuthInvalidHeader_IsRejected(InvalidHeader Vector)
        {

            Assert.That(TOTPAuthorization.TryParse(Vector.Header, out _), Is.False, Vector.Id);

        }

        [TestCaseSource(nameof(HttpAuthInvalidInputs))]
        public void HttpAuthInvalidInput_IsRejected(InvalidAuthInput Vector)
        {

            Assert.That(TOTPAuthorization.TryFormat(Vector.Input.Login, Vector.Input.Totp, out _), Is.False, Vector.Id);

        }

        [TestCaseSource(nameof(HttpHeaderRoundTripVectors))]
        public void HttpHeaderRoundTripVector_Matches(HeaderRoundTripVector Vector)
        {

            var type   = (TOTPHTTPHeaderType) Vector.Input.Type;
            var header = TOTPHTTPHeader.Format(type, Vector.Input.Value);
            var parsed = TOTPHTTPHeader.Parse(header);

            Assert.Multiple(() => {
                Assert.That(header,               Is.EqualTo(Vector.Expected.Header));
                Assert.That((Int32) parsed.Type,  Is.EqualTo(Vector.Input.Type));
                Assert.That(parsed.Value,         Is.EqualTo(Vector.Input.Value));
            });

        }

        [TestCaseSource(nameof(HttpHeaderParseVectors))]
        public void HttpHeaderParseVector_Matches(HeaderParseVector Vector)
        {

            Assert.That(TOTPHTTPHeader.TryParse(Vector.Header, out var parsed, out _), Is.True, Vector.Id);

            Assert.Multiple(() => {
                Assert.That((Int32) parsed!.Type, Is.EqualTo(Vector.Expected.Type));
                Assert.That(parsed.Value,         Is.EqualTo(Vector.Expected.Value));
            });

        }

        [TestCaseSource(nameof(HttpHeaderInvalidHeaders))]
        public void HttpHeaderInvalidHeader_IsRejected(InvalidHeader Vector)
        {

            Assert.That(TOTPHTTPHeader.TryParse(Vector.Header, out _, out _), Is.False, Vector.Id);

        }

        [TestCaseSource(nameof(HttpHeaderInvalidInputs))]
        public void HttpHeaderInvalidInput_IsRejected(HeaderInvalidInput Vector)
        {

            Assert.That(
                TOTPHTTPHeader.TryFormat((TOTPHTTPHeaderType) Vector.Input.Type, Vector.Input.Value, out _, out _),
                Is.False,
                Vector.Id
            );

        }

        [TestCaseSource(nameof(UrlTemplateVectors))]
        public void UrlTemplateVector_MatchesCanonicalExpected(UrlTemplateVector Vector)
            => AssertUrlVector(Vector);

        [TestCaseSource(nameof(OcppV1Vectors))]
        public void OcppV1Vector_MatchesCanonicalExpected(UrlTemplateVector Vector)
            => AssertUrlVector(Vector);

        private static void AssertUrlVector(UrlTemplateVector Vector)
        {

            var cfg       = Vector.Config;
            var timestamp = DateTimeOffset.FromUnixTimeMilliseconds(Vector.Timestamp);

            TOTPHashAlgorithm? alg = null;
            if (cfg.HashAlgorithm is not null)
            {
                Assert.That(TOTPHashAlgorithmExtensions.TryParse(cfg.HashAlgorithm, out var parsed), Is.True);
                alg = parsed;
            }

            var token = TOTPGenerator.GenerateTOTPs(
                            cfg.SharedSecret,
                            cfg.ValidityTime is Double v ? TimeSpan.FromSeconds(v) : null,
                            cfg.Length,
                            cfg.Alphabet,
                            timestamp,
                            HashAlgorithm: alg
                        ).Current;

            var url = TOTPGenerator.ProcessURLTemplate(
                          Vector.Template,
                          token,
                          Version:           Vector.Params.Version,
                          ChargingStationId: Vector.Params.ChargingStationId,
                          EVSEId:            Vector.Params.EvseId,
                          ConnectorId:       Vector.Params.ConnectorId,
                          EVRoamingEVSEId:   Vector.Params.EvRoamingEVSEId
                      );

            Assert.That(url, Is.EqualTo(Vector.Expected), Vector.Id);

        }

    }

}
