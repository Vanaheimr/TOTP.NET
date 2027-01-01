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

namespace org.GraphDefined.Vanaheimr.TOTP.Tests
{

    [TestFixture]
    public class TOTPAuthorizationTests
    {

        [Test]
        public void Format_RejectsEmptyAndAmbiguousWhitespace()
        {
            Assert.Multiple(() => {
                Assert.That(TOTPAuthorization.TryFormat("",                 "CN63y502maVh", out _), Is.False);
                Assert.That(TOTPAuthorization.TryFormat("   ",              "CN63y502maVh", out _), Is.False);
                Assert.That(TOTPAuthorization.TryFormat(null,               "CN63y502maVh", out _), Is.False);
                Assert.That(TOTPAuthorization.TryFormat("station-1",        "",             out _), Is.False);
                Assert.That(TOTPAuthorization.TryFormat("station-1",        null,           out _), Is.False);
                Assert.That(TOTPAuthorization.TryFormat("\u0085station-1",  "CN63y502maVh", out _), Is.False);
                Assert.That(TOTPAuthorization.TryFormat("station-1\uFEFF",  "CN63y502maVh", out _), Is.False);
            });
        }

        [Test]
        public void ToString_RedactsToken()
        {
            var creds = new TOTPCredentials("chargingstation-0001", "CN63y502maVh");
            Assert.That(creds.ToString(), Does.Not.Contain("CN63y502maVh"));
            Assert.That(creds.ToString(), Does.Contain("chargingstation-0001"));
        }

        [Test]
        public void TOTPHTTPHeader_EnforcesSpecSyntax()
        {
            Assert.Multiple(() => {
                Assert.That(TOTPHTTPHeader.TryParse("0 CN63y502maVh",       out var raw,   out _), Is.True);
                Assert.That(raw!.Type,  Is.EqualTo(TOTPHTTPHeaderType.RAW));
                Assert.That(raw.Value,  Is.EqualTo("CN63y502maVh"));

                Assert.That(TOTPHTTPHeader.TryParse(" \t1 gAzxPfYtmRgd\t ", out var bound, out _), Is.True);
                Assert.That(bound!.Type, Is.EqualTo(TOTPHTTPHeaderType.TLSChannelBinding));
                Assert.That(bound.Value, Is.EqualTo("gAzxPfYtmRgd"));

                foreach (var bad in new[] {
                    "", "   ", "2 CN63y502maVh", "0  CN63y502maVh", "0 CN63 y502maVh",
                    "0\tCN63y502maVh", "\u00850 CN63y502maVh", "0 CN63y502maVh\uFEFF", "0 CN63y502ä"
                })
                {
                    Assert.That(TOTPHTTPHeader.TryParse(bad, out _, out _), Is.False, bad);
                }
            });
        }

    }

}
