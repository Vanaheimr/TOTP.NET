/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

namespace org.GraphDefined.Vanaheimr.TOTP.Tests
{

    [TestFixture]
    public class TOTPGeneratorTests
    {

        private const String Secret = "secure!Charging!";
        private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeMilliseconds(1716423785000);

        [Test]
        public void NullSharedSecret_ThrowsArgumentNullException()
        {
            Assert.Multiple(() => {
                Assert.Throws<ArgumentNullException>(() => TOTPGenerator.GenerateTOTP (null!));
                Assert.Throws<ArgumentNullException>(() => TOTPGenerator.GenerateTOTPs(null!));
            });
        }

        [Test]
        public void VerifyTOTP_AcceptsAdjacentSlotsAndNothingBeyond()
        {
            var slot = TimeSpan.FromSeconds(30);
            var results = new[] { -2, -1, 0, 1, 2 }
                .Select(offset => {
                    var token = TOTPGenerator.GenerateTOTP(Secret, slot, TOTPTimestamp: Now + offset * slot).Current;
                    return TOTPGenerator.VerifyTOTP(token, Secret, slot, TOTPTimestamp: Now);
                })
                .ToArray();

            Assert.That(results, Is.EqualTo(new[] { false, true, true, true, false }));
        }

        [Test]
        public void VerifyTOTP_ChannelBinding_NeverDowngradesAndNeverHidesInvalidConfig()
        {
            var material = Enumerable.Range(0, 32).Select(i => (Byte) i).ToArray();
            var other    = Enumerable.Range(1, 32).Select(i => (Byte) i).ToArray();
            var raw      = TOTPGenerator.GenerateTOTP(Secret, TOTPTimestamp: Now).Current;
            var bound    = TOTPGenerator.GenerateTOTP(Secret, TOTPTimestamp: Now, TLSExporterMaterial: material).Current;

            Assert.Multiple(() => {
                Assert.That(TOTPGenerator.VerifyTOTP(bound, Secret, TOTPTimestamp: Now, TLSExporterMaterial: material, TLSChannelBinding: true), Is.True);
                Assert.That(TOTPGenerator.VerifyTOTP(bound, Secret, TOTPTimestamp: Now, TLSExporterMaterial: other,    TLSChannelBinding: true), Is.False);
                Assert.That(TOTPGenerator.VerifyTOTP(raw,   Secret, TOTPTimestamp: Now, TLSExporterMaterial: material, TLSChannelBinding: true), Is.False);
                Assert.That(TOTPGenerator.VerifyTOTP(raw,   Secret, TOTPTimestamp: Now, TLSExporterMaterial: null,     TLSChannelBinding: true), Is.False);
                Assert.That(TOTPGenerator.VerifyTOTP(raw,   Secret, TOTPTimestamp: Now, TLSExporterMaterial: [],       TLSChannelBinding: true), Is.False);
                Assert.Throws<ArgumentException>(() => TOTPGenerator.VerifyTOTP(raw, "short", TOTPTimestamp: Now, TLSChannelBinding: true));
            });
        }

        [Test]
        public void RingBuffer_PositionRepeatsAfterHashLength()
        {
            var (current, _, _) = TOTPGenerator.GenerateTOTP(Secret, TimeSpan.FromSeconds(30), 96, null, Now);
            Assert.Multiple(() => {
                Assert.That(current.Substring(32, 32), Is.EqualTo(current.Substring(0, 32)));
                Assert.That(current.Substring(64, 32), Is.EqualTo(current.Substring(0, 32)));
            });
        }

        [Test]
        public void EmptyTLSExporterMaterial_EqualsNoMaterial()
        {
            var raw   = TOTPGenerator.GenerateTOTPs(Secret, TOTPTimestamp: Now);
            var empty = TOTPGenerator.GenerateTOTPs(Secret, TOTPTimestamp: Now, TLSExporterMaterial: []);
            Assert.That(empty, Is.EqualTo(raw));
        }

        [Test]
        public void WindowEndTime_IsFixedWithinSlotAndPreservesOffset()
        {
            var windowStart = new DateTimeOffset(2024, 6, 17, 10, 0, 0, TimeSpan.FromHours(2));
            var early       = TOTPGenerator.GenerateTOTP(Secret, TimeSpan.FromSeconds(30), TOTPTimestamp: windowStart);
            var late        = TOTPGenerator.GenerateTOTP(Secret, TimeSpan.FromSeconds(30), TOTPTimestamp: windowStart + TimeSpan.FromMilliseconds(29999));

            Assert.Multiple(() => {
                Assert.That(early.EndTime,              Is.EqualTo(windowStart + TimeSpan.FromSeconds(30)));
                Assert.That(late.EndTime,               Is.EqualTo(early.EndTime));
                Assert.That(early.EndTime.Offset,       Is.EqualTo(TimeSpan.FromHours(2)));
                Assert.That(late.RemainingTime,         Is.EqualTo(TimeSpan.FromMilliseconds(1)));
            });
        }

        [Test]
        public void HashAlgorithm_ParsesAndFormatsSHA2AndSHA3()
        {
            Assert.Multiple(() => {
                Assert.That(TOTPHashAlgorithmExtensions.TryParse("sha3-256",       out var s3_256), Is.True);
                Assert.That(s3_256,                                                                 Is.EqualTo(TOTPHashAlgorithm.SHA3_256));
                Assert.That(TOTPHashAlgorithmExtensions.TryParse("SHA3_384",       out var s3_384), Is.True);
                Assert.That(s3_384,                                                                 Is.EqualTo(TOTPHashAlgorithm.SHA3_384));
                Assert.That(TOTPHashAlgorithmExtensions.TryParse("HMAC-SHA3-512",  out var s3_512), Is.True);
                Assert.That(s3_512,                                                                 Is.EqualTo(TOTPHashAlgorithm.SHA3_512));
                Assert.That(TOTPHashAlgorithm.SHA3_256.AsText(),                                    Is.EqualTo("sha3-256"));
                Assert.That(TOTPHashAlgorithm.SHA3_384.AsText(),                                    Is.EqualTo("sha3-384"));
                Assert.That(TOTPHashAlgorithm.SHA3_512.AsText(),                                    Is.EqualTo("sha3-512"));
            });
        }

        [Test]
        public void BouncyCastleSHA3Fallback_MatchesNativeHMACSHA3()
        {
            var key = "secure!Charging!"u8.ToArray();
            var msg = new Byte[] { 0x00, 0x00, 0x00, 0x00, 0x03, 0x67, 0x20, 0xAF };

            using var bc256 = TOTPHashAlgorithmExtensions.CreateBouncyCastleSHA3HMAC(256, key);
            using var bc384 = TOTPHashAlgorithmExtensions.CreateBouncyCastleSHA3HMAC(384, key);
            using var bc512 = TOTPHashAlgorithmExtensions.CreateBouncyCastleSHA3HMAC(512, key);

            var d256 = bc256.ComputeHash(msg);
            var d384 = bc384.ComputeHash(msg);
            var d512 = bc512.ComputeHash(msg);

            Assert.Multiple(() => {
                Assert.That(d256, Has.Length.EqualTo(32));
                Assert.That(d384, Has.Length.EqualTo(48));
                Assert.That(d512, Has.Length.EqualTo(64));

                if (System.Security.Cryptography.HMACSHA3_256.IsSupported)
                {
                    using var nat256 = new System.Security.Cryptography.HMACSHA3_256(key);
                    Assert.That(d256, Is.EqualTo(nat256.ComputeHash(msg)));
                }
                if (System.Security.Cryptography.HMACSHA3_384.IsSupported)
                {
                    using var nat384 = new System.Security.Cryptography.HMACSHA3_384(key);
                    Assert.That(d384, Is.EqualTo(nat384.ComputeHash(msg)));
                }
                if (System.Security.Cryptography.HMACSHA3_512.IsSupported)
                {
                    using var nat512 = new System.Security.Cryptography.HMACSHA3_512(key);
                    Assert.That(d512, Is.EqualTo(nat512.ComputeHash(msg)));
                }
            });
        }

    }

}
