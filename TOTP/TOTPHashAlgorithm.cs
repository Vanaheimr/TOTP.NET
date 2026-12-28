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

#region Usings

using System.Security.Cryptography;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

#endregion

namespace org.GraphDefined.Vanaheimr.TOTP
{

    /// <summary>
    /// The HMAC hash algorithm used to derive a Time-based One-Time Password (TOTP).
    ///
    /// Shared across TOTP.NET, TOTP.ts, TOTP.rs and TOTP.py. All implementations
    /// default to HMAC-SHA256 and support HMAC-SHA256/384/512 as well as
    /// HMAC-SHA3-256/384/512.
    ///
    /// The hash length also bounds the useful token length: the token characters are
    /// read from the HMAC output as a ring buffer, so a token longer than 32/48/64
    /// characters repeats itself and gains no further entropy.
    /// </summary>
    public enum TOTPHashAlgorithm
    {

        /// <summary>
        /// HMAC-SHA256, 32 hash bytes (the default).
        /// </summary>
        SHA256   = 0,

        /// <summary>
        /// HMAC-SHA384, 48 hash bytes.
        /// </summary>
        SHA384   = 1,

        /// <summary>
        /// HMAC-SHA512, 64 hash bytes.
        /// </summary>
        SHA512   = 2,

        /// <summary>
        /// HMAC-SHA3-256, 32 hash bytes.
        /// </summary>
        SHA3_256 = 3,

        /// <summary>
        /// HMAC-SHA3-384, 48 hash bytes.
        /// </summary>
        SHA3_384 = 4,

        /// <summary>
        /// HMAC-SHA3-512, 64 hash bytes.
        /// </summary>
        SHA3_512 = 5

    }


    /// <summary>
    /// Extension methods for TOTP hash algorithms.
    /// </summary>
    public static class TOTPHashAlgorithmExtensions
    {

        /// <summary>
        /// The shared specification error message for an unknown hash algorithm.
        /// </summary>
        public const String UnknownHashAlgorithmErrorMessage =
            "The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!";


        #region (static) TryParse   (Text, out HashAlgorithm)

        /// <summary>
        /// Try to parse the given text as a TOTP hash algorithm.
        /// Matching is case-insensitive and ignores '-' and '_', so that "sha256",
        /// "SHA-256", "HMAC_SHA512", "sha3-256" and "HMAC_SHA3_512" are all accepted.
        /// </summary>
        /// <param name="Text">A text representation of a TOTP hash algorithm.</param>
        /// <param name="HashAlgorithm">The parsed TOTP hash algorithm.</param>
        public static Boolean TryParse(String?                Text,
                                       out TOTPHashAlgorithm  HashAlgorithm)
        {
            if (Text is null)
            {
                HashAlgorithm = default;
                return false;
            }

            return TryParse(Text.AsSpan(), out HashAlgorithm);
        }

        /// <summary>
        /// Try to parse the given text as a TOTP hash algorithm.
        /// Matching is case-insensitive and ignores '-' and '_', so that "sha256",
        /// "SHA-256", "HMAC_SHA512", "sha3-256" and "HMAC_SHA3_512" are all accepted.
        /// </summary>
        /// <param name="Text">A text representation of a TOTP hash algorithm.</param>
        /// <param name="HashAlgorithm">The parsed TOTP hash algorithm.</param>
        public static Boolean TryParse(ReadOnlySpan<Char>     Text,
                                       out TOTPHashAlgorithm  HashAlgorithm)
        {

            Span<Char> normalized = stackalloc Char[16];
            var length = 0;

            foreach (var character in Text)
            {

                if (character is '-' or '_')
                    continue;

                if (length == normalized.Length)
                {
                    HashAlgorithm = default;
                    return false;
                }

                normalized[length++] = Char.ToLowerInvariant(character);

            }

            switch (normalized[..length])
            {

                case "sha256":
                case "hmacsha256":
                    HashAlgorithm = TOTPHashAlgorithm.SHA256;
                    return true;

                case "sha384":
                case "hmacsha384":
                    HashAlgorithm = TOTPHashAlgorithm.SHA384;
                    return true;

                case "sha512":
                case "hmacsha512":
                    HashAlgorithm = TOTPHashAlgorithm.SHA512;
                    return true;

                case "sha3256":
                case "hmacsha3256":
                    HashAlgorithm = TOTPHashAlgorithm.SHA3_256;
                    return true;

                case "sha3384":
                case "hmacsha3384":
                    HashAlgorithm = TOTPHashAlgorithm.SHA3_384;
                    return true;

                case "sha3512":
                case "hmacsha3512":
                    HashAlgorithm = TOTPHashAlgorithm.SHA3_512;
                    return true;

                default:
                    HashAlgorithm = default;
                    return false;

            }

        }

        #endregion

        #region (static) AsText     (this HashAlgorithm)

        /// <summary>
        /// Return the canonical text representation of the given TOTP hash algorithm
        /// (<c>sha256</c>, <c>sha384</c>, <c>sha512</c>, <c>sha3-256</c>, <c>sha3-384</c>, or <c>sha3-512</c>).
        /// </summary>
        /// <param name="HashAlgorithm">A TOTP hash algorithm.</param>
        public static String AsText(this TOTPHashAlgorithm HashAlgorithm)

            => HashAlgorithm switch {
                   TOTPHashAlgorithm.SHA384    => "sha384",
                   TOTPHashAlgorithm.SHA512    => "sha512",
                   TOTPHashAlgorithm.SHA3_256  => "sha3-256",
                   TOTPHashAlgorithm.SHA3_384  => "sha3-384",
                   TOTPHashAlgorithm.SHA3_512  => "sha3-512",
                   _                           => "sha256"
               };

        #endregion

        #region (static) CreateHMAC (this HashAlgorithm, Key)

        /// <summary>
        /// Create a new keyed HMAC for the given TOTP hash algorithm.
        /// Uses native .NET <see cref="HMACSHA3_256"/>/<see cref="HMACSHA3_384"/>/<see cref="HMACSHA3_512"/>
        /// where supported by the OS and falls back to BouncyCastle.Cryptography (e.g. on macOS).
        /// </summary>
        /// <param name="HashAlgorithm">A TOTP hash algorithm.</param>
        /// <param name="Key">The key of the HMAC.</param>
        public static HMAC CreateHMAC(this TOTPHashAlgorithm  HashAlgorithm,
                                      Byte[]                  Key)

            => HashAlgorithm switch {
                   TOTPHashAlgorithm.SHA256    => new HMACSHA256(Key),
                   TOTPHashAlgorithm.SHA384    => new HMACSHA384(Key),
                   TOTPHashAlgorithm.SHA512    => new HMACSHA512(Key),
                   TOTPHashAlgorithm.SHA3_256  => HMACSHA3_256.IsSupported
                                                      ? new HMACSHA3_256(Key)
                                                      : CreateBouncyCastleSHA3HMAC(256, Key),
                   TOTPHashAlgorithm.SHA3_384  => HMACSHA3_384.IsSupported
                                                      ? new HMACSHA3_384(Key)
                                                      : CreateBouncyCastleSHA3HMAC(384, Key),
                   TOTPHashAlgorithm.SHA3_512  => HMACSHA3_512.IsSupported
                                                      ? new HMACSHA3_512(Key)
                                                      : CreateBouncyCastleSHA3HMAC(512, Key),
                   _                           => throw new ArgumentException(UnknownHashAlgorithmErrorMessage,
                                                                              nameof(HashAlgorithm))
               };

        /// <summary>
        /// Creates a BouncyCastle-backed HMAC-SHA3 instance (temporary fallback for platforms
        /// such as macOS where .NET's native <see cref="HMACSHA3_256"/> is unsupported).
        /// Exposed internally so unit tests can verify byte-level parity on all platforms.
        /// </summary>
        internal static HMAC CreateBouncyCastleSHA3HMAC(Int32   BitLength,
                                                        Byte[]  Key)
            => new BouncyCastleSHA3HMAC(BitLength, Key);

        #endregion

        #region (private) BouncyCastleSHA3HMAC

        private sealed class BouncyCastleSHA3HMAC : HMAC
        {

            private readonly HMac   hmac;
            private readonly Int32  macSize;

            public BouncyCastleSHA3HMAC(Int32   BitLength,
                                        Byte[]  Key)
            {
                ArgumentNullException.ThrowIfNull(Key);
                this.HashSizeValue = BitLength;
                this.hmac          = new HMac(new Sha3Digest(BitLength));
                this.macSize       = hmac.GetMacSize();
                this.KeyValue      = (Byte[]) Key.Clone();
                this.hmac.Init(new KeyParameter(this.KeyValue));
            }

            public override Byte[] Key
            {
                get => (Byte[]) KeyValue.Clone();
                set
                {
                    ArgumentNullException.ThrowIfNull(value);
                    CryptographicOperations.ZeroMemory(KeyValue);
                    KeyValue = (Byte[]) value.Clone();
                    hmac.Init(new KeyParameter(KeyValue));
                }
            }

            public override void Initialize()
                => hmac.Reset();

            protected override void HashCore(Byte[] rgb, Int32 ib, Int32 cb)
                => hmac.BlockUpdate(rgb, ib, cb);

            protected override void HashCore(ReadOnlySpan<Byte> source)
                => hmac.BlockUpdate(source);

            protected override Byte[] HashFinal()
            {
                var result = new Byte[macSize];
                hmac.DoFinal(result, 0);
                return result;
            }

            protected override Boolean TryHashFinal(Span<Byte> destination, out Int32 bytesWritten)
            {
                if (destination.Length < macSize)
                {
                    bytesWritten = 0;
                    return false;
                }

                hmac.DoFinal(destination);
                bytesWritten = macSize;
                return true;
            }

            protected override void Dispose(Boolean disposing)
            {
                if (disposing)
                {
                    hmac.Reset();
                    if (KeyValue is not null)
                        CryptographicOperations.ZeroMemory(KeyValue);
                }

                base.Dispose(disposing);
            }

        }

        #endregion

    }

}
