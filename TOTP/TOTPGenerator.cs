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

#region Usings

using System.Text;
using System.Security.Cryptography;

#endregion

namespace org.GraphDefined.Vanaheimr.TOTP
{

    /// <summary>
    /// Generate and verify Time-based One-Time Passwords (TOTPs) following the
    /// frozen Open Charging Technology TOTP Token Format v1.0 specification.
    ///
    /// Classic TOTP per RFC 6238 emits 6–8 decimal digits for human entry.
    /// Here the token is exchanged between machines (OCPP 2.1 dynamic QR codes,
    /// HTTP authentication, OCPI token hardening), supporting custom alphabets
    /// (Base62 by default), variable lengths (4–255, default 12), HMAC-SHA256/
    /// SHA384/SHA512, and optional TLS v1.3 channel binding.
    /// </summary>
    public static class TOTPGenerator
    {

        /// <summary>
        /// The default validity time of a token: 30 seconds.
        /// </summary>
        public static readonly TimeSpan DefaultValidityTime = TimeSpan.FromSeconds(30);

        /// <summary>
        /// The default length of a token: 12 characters.
        /// </summary>
        public const UInt32 DefaultTOTPLength = 12;

        /// <summary>
        /// The default alphabet: Base62 (digits, lowercase letters, uppercase letters).
        /// </summary>
        public const String DefaultAlphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

        /// <summary>
        /// The default TLS exporter label for TOTP generation with TLS v1.3 channel binding.
        /// </summary>
        public const String TLSExporterLabel = "EXPORTER-Time-Based-One-Time-Password-v1";

        /// <summary>
        /// How many bytes of TLS exporter material a token is bound with, under
        /// <see cref="TLSExporterLabel"/> and an empty context: both ends of a
        /// connection have to ask for the same, or they bind to different things.
        /// </summary>
        public const Int32 TLSExporterLength = 32;


        #region Whitespace (spec section 3)

        /// <summary>
        /// What the token format specification calls whitespace (section 3): trimmed
        /// from both ends of a shared secret, of an alphabet and of a login.
        /// </summary>
        /// <remarks>
        /// Not String.Trim() and Char.IsWhiteSpace(): those take U+0085 for whitespace
        /// and U+FEFF for a character like any other, while JavaScript has it the other
        /// way round.
        /// </remarks>
        private static readonly Char[] whitespace = [
            '\u0009', '\u000A', '\u000B', '\u000C', '\u000D', '\u0020', '\u00A0', '\u1680',
            '\u2000', '\u2001', '\u2002', '\u2003', '\u2004', '\u2005', '\u2006', '\u2007', '\u2008', '\u2009', '\u200A',
            '\u2028', '\u2029', '\u202F', '\u205F', '\u3000'
        ];

        /// <summary>
        /// Whitespace to some languages and an ordinary character to others: the next
        /// line character and the byte order mark. Never trimmed, but rejected wherever
        /// they stand.
        /// </summary>
        private static readonly Char[] ambiguousWhitespace = [ '\u0085', '\uFEFF' ];

        /// <summary>
        /// The given text without the whitespace around it, as the token format
        /// specification lists it (section 3).
        /// </summary>
        /// <param name="Text">A text.</param>
        public static String TrimWhitespace(String Text)
            => Text.Trim(whitespace);

        /// <summary>
        /// Whether the given text contains U+0085 (next line) or U+FEFF (byte order mark).
        /// </summary>
        /// <param name="Text">A text.</param>
        public static Boolean ContainsAmbiguousWhitespace(String Text)
            => Text.IndexOfAny(ambiguousWhitespace) >= 0;

        /// <summary>
        /// Whether the given text contains any specification whitespace, U+0085 or U+FEFF.
        /// </summary>
        /// <param name="Text">A text.</param>
        public static Boolean ContainsWhitespace(String Text)
            => Text.IndexOfAny(whitespace) >= 0 ||
               ContainsAmbiguousWhitespace(Text);

        #endregion


        #region (private) ValidateAndNormalize

        private static (String             SharedSecret,
                        UInt64             ValiditySeconds,
                        UInt32             TOTPLength,
                        String             Alphabet,
                        DateTimeOffset     Timestamp,
                        TOTPHashAlgorithm  HashAlgorithm)

            ValidateAndNormalize(String              SharedSecret,
                                 TimeSpan?           ValidityTime,
                                 UInt32?             TOTPLength,
                                 String?             Alphabet,
                                 DateTimeOffset?     TOTPTimestamp,
                                 TOTPHashAlgorithm?  HashAlgorithm)
        {

            if (SharedSecret is null)
                throw new ArgumentNullException(nameof(SharedSecret),
                                                "The given shared secret must not be null or empty!");

            var trimmedSecret  = TrimWhitespace(SharedSecret);
            var validity       = ValidityTime  ?? DefaultValidityTime;
            var length         = TOTPLength    ?? DefaultTOTPLength;
            var trimmedAlpha   = TrimWhitespace(Alphabet ?? DefaultAlphabet);
            var algorithm      = HashAlgorithm ?? TOTPHashAlgorithm.SHA256;

            if (String.IsNullOrEmpty(trimmedSecret))
                throw new ArgumentNullException(nameof(SharedSecret),
                                                "The given shared secret must not be null or empty!");

            if (ContainsWhitespace(trimmedSecret))
                throw new ArgumentException("The given shared secret must not contain any whitespace characters!",
                                            nameof(SharedSecret));

            if (trimmedSecret.Length < 16)
                throw new ArgumentException("The length of the given shared secret must be at least 16 characters!",
                                            nameof(SharedSecret));

            if (validity.Ticks <= 0 || validity.Ticks % TimeSpan.TicksPerSecond != 0)
                throw new ArgumentException("The validity time must be a positive integer number of seconds!",
                                            nameof(ValidityTime));

            if (length < 4 || length > 255)
                throw new ArgumentException("The expected length of the TOTP must be between 4 and 255 characters!",
                                            nameof(TOTPLength));

            if (TOTPTimestamp.HasValue && TOTPTimestamp.Value.ToUnixTimeMilliseconds() < 0)
                throw new ArgumentException("The timestamp must be a non-negative Unix timestamp in milliseconds!",
                                            nameof(TOTPTimestamp));

            if (!Enum.IsDefined(algorithm))
                throw new ArgumentException(TOTPHashAlgorithmExtensions.UnknownHashAlgorithmErrorMessage,
                                            nameof(HashAlgorithm));

            if (String.IsNullOrEmpty(trimmedAlpha))
                throw new ArgumentNullException(nameof(Alphabet),
                                                "The given alphabet must not be null or empty!");

            if (trimmedAlpha.Length < 4)
                throw new ArgumentException("The given alphabet must contain at least 4 characters!",
                                            nameof(Alphabet));

            if (trimmedAlpha.Any(Char.IsSurrogate))
                throw new ArgumentException("The given alphabet must not contain any characters outside the Basic Multilingual Plane!",
                                            nameof(Alphabet));

            if (trimmedAlpha.Distinct().Count() != trimmedAlpha.Length)
                throw new ArgumentException("The given alphabet must not contain duplicate characters!",
                                            nameof(Alphabet));

            if (ContainsWhitespace(trimmedAlpha))
                throw new ArgumentException("The given alphabet must not contain any whitespace characters!",
                                            nameof(Alphabet));

            var timestamp = TOTPTimestamp ?? DateTimeOffset.UtcNow;

            if (timestamp.ToUnixTimeMilliseconds() < 0)
                throw new ArgumentException("The timestamp must be a non-negative Unix timestamp in milliseconds!",
                                            nameof(TOTPTimestamp));

            return (
                trimmedSecret,
                (UInt64) (validity.Ticks / TimeSpan.TicksPerSecond),
                length,
                trimmedAlpha,
                timestamp,
                algorithm
            );

        }

        #endregion

        #region (private) CalcTOTPSlot

        private static String CalcTOTPSlot(UInt64             CurrentSlot,
                                           UInt32             TOTPLength,
                                           String             Alphabet,
                                           HMAC               HMAC,
                                           TOTPHashAlgorithm  HashAlgorithm,
                                           Byte[]?            TLSExporterMaterial = null)
        {

            var slotBytes = BitConverter.GetBytes(CurrentSlot);

            // Network byte order (big-endian, spec section 4.2).
            if (BitConverter.IsLittleEndian)
                Array.Reverse(slotBytes);

            var firstHash = HMAC.ComputeHash(slotBytes);
            Byte[] currentHash;

            try
            {
                if (TLSExporterMaterial?.Length > 0)
                {
                    using var channelBindingHMAC = HashAlgorithm.CreateHMAC(TLSExporterMaterial);
                    currentHash = channelBindingHMAC.ComputeHash(firstHash);
                }
                else
                {
                    currentHash = firstHash;
                }

                try
                {
                    var stringBuilder = new StringBuilder((Int32) TOTPLength);

                    // Offset: low nibble of the last hash byte (spec section 4.2).
                    var offset = currentHash[^1] & 0x0F;

                    // Both modulo operations below are frozen parts of the shared token format:
                    //  * "% Alphabet.Length" has a modulo bias for alphabet sizes not dividing 256.
                    //  * "% currentHash.Length" reads the hash as a ring buffer.
                    for (var i = 0; i < TOTPLength; i++)
                        stringBuilder.Append(Alphabet[currentHash[(offset + i) % currentHash.Length] % Alphabet.Length]);

                    return stringBuilder.ToString();
                }
                finally
                {
                    if (!ReferenceEquals(currentHash, firstHash))
                        CryptographicOperations.ZeroMemory(currentHash);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(firstHash);
            }

        }

        #endregion


        #region GenerateTOTP  (           SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, TOTPTimestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP and the remaining time until the TOTP will change.
        /// </summary>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTP(String              SharedSecret,
                         TimeSpan?           ValidityTime          = null,
                         UInt32?             TOTPLength            = DefaultTOTPLength,
                         String?             Alphabet              = null,
                         DateTimeOffset?     TOTPTimestamp         = null,
                         Byte[]?             TLSExporterMaterial   = null,
                         TOTPHashAlgorithm?  HashAlgorithm         = null)
        {

            var (secret, validitySeconds, length, alphabet, timestamp, algorithm) =
                ValidateAndNormalize(SharedSecret, ValidityTime, TOTPLength, Alphabet, TOTPTimestamp, HashAlgorithm);

            var currentUnixTime  = (UInt64) timestamp.ToUnixTimeSeconds();
            var currentSlot      = currentUnixTime / validitySeconds;
            var endTime          = DateTimeOffset.FromUnixTimeSeconds((Int64) ((currentSlot + 1) * validitySeconds)).ToOffset(timestamp.Offset);
            var remainingTime    = endTime - timestamp;

            var secretBytes = Encoding.UTF8.GetBytes(secret);
            try
            {
                using var hmac = algorithm.CreateHMAC(secretBytes);

                return (
                    CalcTOTPSlot(currentSlot, length, alphabet, hmac, algorithm, TLSExporterMaterial),
                    remainingTime,
                    endTime
                );
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secretBytes);
            }

        }

        #endregion

        #region GenerateTOTP  (Timestamp, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                       TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate the current TOTP and the remaining time until the TOTP will change.
        /// </summary>
        public static (String          Current,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTP(DateTimeOffset      Timestamp,
                         String              SharedSecret,
                         TimeSpan?           ValidityTime          = null,
                         UInt32?             TOTPLength            = DefaultTOTPLength,
                         String?             Alphabet              = null,
                         Byte[]?             TLSExporterMaterial   = null,
                         TOTPHashAlgorithm?  HashAlgorithm         = null)

                => GenerateTOTP(
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       Timestamp,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion

        #region GenerateTOTPs (           SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null, TOTPTimestamp = null, TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate previous, current and next TOTPs and the remaining time until the current TOTP will change.
        /// </summary>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTPs(String              SharedSecret,
                          TimeSpan?           ValidityTime          = null,
                          UInt32?             TOTPLength            = DefaultTOTPLength,
                          String?             Alphabet              = null,
                          DateTimeOffset?     TOTPTimestamp         = null,
                          Byte[]?             TLSExporterMaterial   = null,
                          TOTPHashAlgorithm?  HashAlgorithm         = null)
        {

            var (secret, validitySeconds, length, alphabet, timestamp, algorithm) =
                ValidateAndNormalize(SharedSecret, ValidityTime, TOTPLength, Alphabet, TOTPTimestamp, HashAlgorithm);

            var currentUnixTime  = (UInt64) timestamp.ToUnixTimeSeconds();
            var currentSlot      = currentUnixTime / validitySeconds;
            var endTime          = DateTimeOffset.FromUnixTimeSeconds((Int64) ((currentSlot + 1) * validitySeconds)).ToOffset(timestamp.Offset);
            var remainingTime    = endTime - timestamp;

            var secretBytes = Encoding.UTF8.GetBytes(secret);
            try
            {
                using var hmac = algorithm.CreateHMAC(secretBytes);

                return (
                    CalcTOTPSlot(unchecked(currentSlot - 1), length, alphabet, hmac, algorithm, TLSExporterMaterial),
                    CalcTOTPSlot(currentSlot,                length, alphabet, hmac, algorithm, TLSExporterMaterial),
                    CalcTOTPSlot(unchecked(currentSlot + 1), length, alphabet, hmac, algorithm, TLSExporterMaterial),
                    remainingTime,
                    endTime
                );
            }
            finally
            {
                CryptographicOperations.ZeroMemory(secretBytes);
            }

        }

        #endregion

        #region GenerateTOTPs (Timestamp, SharedSecret, ValidityTime = null, TOTPLength = 12, Alphabet = null,                       TLSExporterMaterial = null, HashAlgorithm = null)

        /// <summary>
        /// Calculate previous, current and next TOTPs and the remaining time until the current TOTP will change.
        /// </summary>
        public static (String          Previous,
                       String          Current,
                       String          Next,
                       TimeSpan        RemainingTime,
                       DateTimeOffset  EndTime)

            GenerateTOTPs(DateTimeOffset      Timestamp,
                          String              SharedSecret,
                          TimeSpan?           ValidityTime          = null,
                          UInt32?             TOTPLength            = DefaultTOTPLength,
                          String?             Alphabet              = null,
                          Byte[]?             TLSExporterMaterial   = null,
                          TOTPHashAlgorithm?  HashAlgorithm         = null)

                => GenerateTOTPs(
                       SharedSecret,
                       ValidityTime,
                       TOTPLength,
                       Alphabet,
                       Timestamp,
                       TLSExporterMaterial,
                       HashAlgorithm
                   );

        #endregion

        #region VerifyTOTP    (TOTP, SharedSecret, ...)

        /// <summary>
        /// Constant-time comparison of a supplied token against an expected token.
        /// </summary>
        public static Boolean MatchesToken(String? Supplied,
                                           String  Expected)
            => Supplied is not null &&
               Supplied.Length == Expected.Length &&
               CryptographicOperations.FixedTimeEquals(
                   Encoding.UTF8.GetBytes(Supplied),
                   Encoding.UTF8.GetBytes(Expected)
               );

        /// <summary>
        /// Verify whether <paramref name="TOTP"/> matches the previous, current or next
        /// slot in constant time (spec section 7).
        ///
        /// Options are always validated before rejecting a channel-bound login without
        /// exporter material.
        /// </summary>
        public static Boolean VerifyTOTP(String?             TOTP,
                                         String              SharedSecret,
                                         TimeSpan?           ValidityTime          = null,
                                         UInt32?             TOTPLength            = DefaultTOTPLength,
                                         String?             Alphabet              = null,
                                         DateTimeOffset?     TOTPTimestamp         = null,
                                         Byte[]?             TLSExporterMaterial   = null,
                                         TOTPHashAlgorithm?  HashAlgorithm         = null,
                                         Boolean             TLSChannelBinding     = false)
        {

            var (previous, current, next, _, _) = GenerateTOTPs(
                                                      SharedSecret,
                                                      ValidityTime,
                                                      TOTPLength,
                                                      Alphabet,
                                                      TOTPTimestamp,
                                                      TLSExporterMaterial,
                                                      HashAlgorithm
                                                  );

            var cannotBind = TLSChannelBinding && (TLSExporterMaterial is null || TLSExporterMaterial.Length == 0);

            // Evaluate all three slots unconditionally (bitwise '|') to avoid slot timing leaks.
            var matched = MatchesToken(TOTP, previous) |
                          MatchesToken(TOTP, current)  |
                          MatchesToken(TOTP, next);

            return !cannotBind && matched;

        }

        #endregion

        #region ProcessURLTemplate

        /// <summary>
        /// Expand OCPP / Open Charging Cloud URL template placeholders case-insensitively
        /// (<c>{TOTP}</c>, <c>{version}</c>, <c>{chargingstationid}</c>, <c>{evseId}</c>/<c>{evse}</c>,
        /// <c>{connectorId}</c>, <c>{evRoamingEVSEId}</c>/<c>{roamingevseid}</c>, <c>{maxPower}</c>,
        /// <c>{maxEnergy}</c>, <c>{maxTime}</c>, <c>{maxSoC}</c>, <c>{maxCost}</c>, <c>{tariffId}</c>,
        /// <c>{chargingProfile}</c>, <c>{endTime}</c>, <c>{uiLanguage}</c>, <c>{currency}</c>, <c>{signature}</c>).
        /// </summary>
        public static String ProcessURLTemplate(String   URLTemplate,
                                                String   TOTP,
                                                String?  Version             = null,
                                                String?  ChargingStationId   = null,
                                                String?  EVSEId              = null,
                                                String?  ConnectorId         = null,
                                                String?  EVRoamingEVSEId     = null,
                                                String?  MaxPower            = null,
                                                String?  MaxEnergy           = null,
                                                String?  MaxTime             = null,
                                                String?  MaxSoC              = null,
                                                String?  MaxCost             = null,
                                                String?  TariffId            = null,
                                                String?  ChargingProfile     = null,
                                                String?  EndTime             = null,
                                                String?  UILanguage          = null,
                                                String?  Currency            = null,
                                                String?  Signature           = null)
        {

            ArgumentNullException.ThrowIfNull(URLTemplate);
            ArgumentNullException.ThrowIfNull(TOTP);

            return URLTemplate
                       .Replace("{TOTP}",              TOTP,                    StringComparison.OrdinalIgnoreCase)
                       .Replace("{version}",           Version            ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{chargingstationid}", ChargingStationId  ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{evseId}",            EVSEId             ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{evse}",              EVSEId             ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{connectorId}",       ConnectorId        ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{evRoamingEVSEId}",   EVRoamingEVSEId    ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{roamingevseid}",     EVRoamingEVSEId    ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{maxPower}",          MaxPower           ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{maxEnergy}",         MaxEnergy          ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{maxTime}",           MaxTime            ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{maxSoC}",            MaxSoC             ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{maxCost}",           MaxCost            ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{tariffId}",          TariffId           ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{chargingProfile}",   ChargingProfile    ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{endTime}",           EndTime            ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{uiLanguage}",        UILanguage         ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{currency}",          Currency           ?? "", StringComparison.OrdinalIgnoreCase)
                       .Replace("{signature}",         Signature          ?? "", StringComparison.OrdinalIgnoreCase);

        }

        #endregion

    }

}
