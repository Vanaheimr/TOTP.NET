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

using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.TOTP
{

    /// <summary>
    /// The type digit of a standalone <c>TOTP</c> HTTP request header (spec section 6.1).
    /// </summary>
    public enum TOTPHTTPHeaderType
    {

        /// <summary>
        /// Use the raw TOTP value.
        /// </summary>
        RAW               = 0,

        /// <summary>
        /// Use the TOTP value in combination with TLS v1.3 channel binding.
        /// </summary>
        TLSChannelBinding = 1

    }


    /// <summary>
    /// A standalone HTTP <c>TOTP</c> request header: <c>TOTP: &lt;0|1&gt; &lt;token&gt;</c>
    /// (Open Charging Technology TOTP HTTP Authentication v1.0, section 6).
    /// </summary>
    public class TOTPHTTPHeader : IEquatable<TOTPHTTPHeader>,
                                  IComparable<TOTPHTTPHeader>,
                                  IComparable
    {

        #region Properties

        /// <summary>
        /// The TOTP HTTP header type.
        /// </summary>
        public TOTPHTTPHeaderType  Type     { get; }

        /// <summary>
        /// The TOTP value.
        /// </summary>
        public String              Value    { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new TOTP HTTP header.
        /// </summary>
        /// <param name="Type">The TOTP HTTP header type.</param>
        /// <param name="Value">The TOTP value.</param>
        public TOTPHTTPHeader(TOTPHTTPHeaderType  Type,
                              String              Value)
        {

            this.Type   = Type;
            this.Value  = Value;

            unchecked
            {
                this.hashCode = this.Type. GetHashCode() * 3 ^
                                this.Value.GetHashCode();
            }

        }

        #endregion


        #region (static) Format  (Type, Value) / TryFormat

        /// <summary>
        /// Format a standalone <c>TOTP</c> HTTP request header value (<c>0 &lt;token&gt;</c>
        /// or <c>1 &lt;token&gt;</c>, spec section 6.1).
        /// </summary>
        /// <param name="Type">Whether the token is raw (0) or TLS channel-bound (1).</param>
        /// <param name="Value">The TOTP token (1*VCHAR, visible ASCII 0x21..0x7E).</param>
        public static String Format(TOTPHTTPHeaderType  Type,
                                    String              Value)
        {
            if (TryFormat(Type, Value, out var formatted, out var errorResponse))
                return formatted;

            throw new ArgumentException(errorResponse, nameof(Value));
        }

        /// <summary>
        /// Try to format a standalone <c>TOTP</c> HTTP request header value (spec section 6.1).
        /// </summary>
        public static Boolean TryFormat(TOTPHTTPHeaderType                  Type,
                                        String?                             Value,
                                        [NotNullWhen(true)]  out String?    Formatted,
                                        [NotNullWhen(false)] out String?    ErrorResponse)
        {

            Formatted = null;

            if (Type != TOTPHTTPHeaderType.RAW && Type != TOTPHTTPHeaderType.TLSChannelBinding)
            {
                ErrorResponse = "The TOTP HTTP header type must be RAW (0) or TLSChannelBinding (1)!";
                return false;
            }

            if (String.IsNullOrEmpty(Value))
            {
                ErrorResponse = "The TOTP value must not be null or empty!";
                return false;
            }

            foreach (var c in Value)
            {
                if (c < 0x21 || c > 0x7E)
                {
                    ErrorResponse = "The TOTP value must contain visible ASCII characters only!";
                    return false;
                }
            }

            ErrorResponse = null;
            Formatted     = $"{(Byte) Type} {Value}";
            return true;

        }

        #endregion

        #region (static) Parse   (Text)

        /// <summary>
        /// Parse the given text representation of a TOTP HTTP header.
        /// </summary>
        /// <param name="Text">The text to parse.</param>
        public static TOTPHTTPHeader Parse(String Text)
        {
            if (TryParse(Text,
                         out var totpHTTPHeader,
                         out var errorResponse))
            {
                return totpHTTPHeader;
            }

            throw new ArgumentException("The given text representation of a TOTP HTTP header is invalid: " + errorResponse,
                                        nameof(Text));

        }

        #endregion

        #region (static) TryParse(Text, out TOTPHTTPHeader, out ErrorResponse)

        /// <summary>
        /// Try to parse the given text representation of a TOTP HTTP header.
        /// </summary>
        /// <param name="Text">The text to parse.</param>
        /// <param name="TOTPHTTPHeader">The parsed TOTP HTTP header.</param>
        /// <param name="ErrorResponse">An optional error response.</param>
        public static Boolean TryParse(String?                                   Text,
                                       [NotNullWhen(true)]  out TOTPHTTPHeader?  TOTPHTTPHeader,
                                       [NotNullWhen(false)] out String?          ErrorResponse)
        {

            try
            {

                TOTPHTTPHeader = default;

                if (Text is null)
                {
                    ErrorResponse = "The given Text object must not be null or empty!";
                    return false;
                }

                // HTTP OWS (SP / HTAB) only around the field value (RFC 9110 §5.6.3 / spec §6.1).
                Text = Text.Trim(' ', '\t');

                if (Text.Length == 0)
                {
                    ErrorResponse = "The given Text object must not be null or empty!";
                    return false;
                }

                if (Text.Length < 3)
                {
                    ErrorResponse = "The given Text object is too short to be a valid TOTP HTTP header!";
                    return false;
                }

                var type = Text[0] switch {
                    '0' => TOTPHTTPHeaderType.RAW,
                    '1' => TOTPHTTPHeaderType.TLSChannelBinding,
                    _   => (TOTPHTTPHeaderType?) null
                };

                if (!type.HasValue)
                {
                    ErrorResponse = $"The given Text representation of a TOTP HTTP header is invalid: The type info '{Text[0]}' is not valid!";
                    return false;
                }

                if (Text[1] != ' ')
                {
                    ErrorResponse = "The given Text representation of a TOTP HTTP header is invalid: Missing space after type info!";
                    return false;
                }

                // totp-value = 1*VCHAR (0x21..0x7E) — no leading, trailing, or internal whitespace.
                var value = Text[2..];

                if (value.Length == 0)
                {
                    ErrorResponse = "The given Text representation of a TOTP HTTP header is invalid: The TOTP value is missing!";
                    return false;
                }

                foreach (var c in value)
                {
                    if (c < 0x21 || c > 0x7E)
                    {
                        ErrorResponse = "The given Text representation of a TOTP HTTP header is invalid: The TOTP value must contain visible ASCII characters only!";
                        return false;
                    }
                }

                ErrorResponse  = null;
                TOTPHTTPHeader = new TOTPHTTPHeader(type.Value, value);
                return true;

            }
            catch (Exception e)
            {
                TOTPHTTPHeader = default;
                ErrorResponse  = "The given Text representation of a TOTP HTTP header is invalid: " + e.Message;
                return false;
            }

        }

        #endregion

        #region Clone()

        /// <summary>
        /// Clone this TOTP HTTP header.
        /// </summary>
        public TOTPHTTPHeader Clone()
            => new (Type, new String(Value));

        #endregion


        #region Operator overloading

        public static Boolean operator == (TOTPHTTPHeader? TOTPHTTPHeader1,
                                           TOTPHTTPHeader? TOTPHTTPHeader2)
        {
            if (ReferenceEquals(TOTPHTTPHeader1, TOTPHTTPHeader2))
                return true;

            if (TOTPHTTPHeader1 is null || TOTPHTTPHeader2 is null)
                return false;

            return TOTPHTTPHeader1.Equals(TOTPHTTPHeader2);
        }

        public static Boolean operator != (TOTPHTTPHeader? TOTPHTTPHeader1,
                                           TOTPHTTPHeader? TOTPHTTPHeader2)
            => !(TOTPHTTPHeader1 == TOTPHTTPHeader2);

        public static Boolean operator <  (TOTPHTTPHeader? TOTPHTTPHeader1,
                                           TOTPHTTPHeader? TOTPHTTPHeader2)
            => TOTPHTTPHeader1 is null
                   ? throw new ArgumentNullException(nameof(TOTPHTTPHeader1), "The given TOTP HTTP header must not be null!")
                   : TOTPHTTPHeader1.CompareTo(TOTPHTTPHeader2) < 0;

        public static Boolean operator <= (TOTPHTTPHeader? TOTPHTTPHeader1,
                                           TOTPHTTPHeader? TOTPHTTPHeader2)
            => !(TOTPHTTPHeader1 > TOTPHTTPHeader2);

        public static Boolean operator >  (TOTPHTTPHeader? TOTPHTTPHeader1,
                                           TOTPHTTPHeader? TOTPHTTPHeader2)
            => TOTPHTTPHeader1 is null
                   ? throw new ArgumentNullException(nameof(TOTPHTTPHeader1), "The given TOTP HTTP header must not be null!")
                   : TOTPHTTPHeader1.CompareTo(TOTPHTTPHeader2) > 0;

        public static Boolean operator >= (TOTPHTTPHeader? TOTPHTTPHeader1,
                                           TOTPHTTPHeader? TOTPHTTPHeader2)
            => !(TOTPHTTPHeader1 < TOTPHTTPHeader2);

        #endregion

        #region IComparable<TOTPHTTPHeader> Members

        public Int32 CompareTo(Object? Object)
            => Object is TOTPHTTPHeader totpHTTPHeader
                   ? CompareTo(totpHTTPHeader)
                   : throw new ArgumentException("The given object is not a TOTP HTTP header!",
                                                 nameof(Object));

        public Int32 CompareTo(TOTPHTTPHeader? TOTPHTTPHeader)
        {
            if (TOTPHTTPHeader is null)
                throw new ArgumentNullException(nameof(TOTPHTTPHeader), "The given TOTP HTTP header must not be null!");

            var c = Type.CompareTo(TOTPHTTPHeader.Type);

            if (c == 0)
                c = String.Compare(Value, TOTPHTTPHeader.Value, StringComparison.Ordinal);

            return c;
        }

        #endregion

        #region IEquatable<TOTPHTTPHeader> Members

        public override Boolean Equals(Object? Object)
            => Object is TOTPHTTPHeader totpHTTPHeader && Equals(totpHTTPHeader);

        public Boolean Equals(TOTPHTTPHeader? TOTPHTTPHeader)
            => TOTPHTTPHeader is not null &&
               Type.Equals(TOTPHTTPHeader.Type) &&
               String.Equals(Value, TOTPHTTPHeader.Value, StringComparison.Ordinal);

        #endregion

        #region (override) GetHashCode() / ToString()

        private readonly Int32 hashCode;

        public override Int32 GetHashCode()
            => hashCode;

        public override String ToString()
            => $"{(Byte) Type} {Value}";

        #endregion

    }

}
