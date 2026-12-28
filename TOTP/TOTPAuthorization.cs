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
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.TOTP
{

    /// <summary>
    /// The parsed credentials of an <c>Authorization: TOTP</c> header.
    /// </summary>
    public sealed class TOTPCredentials : IEquatable<TOTPCredentials>
    {

        /// <summary>
        /// The login: the name under which the verifier looks up the TOTP
        /// configuration — a role, not necessarily a natural person.
        /// </summary>
        public String Login { get; }

        /// <summary>
        /// The time-based one-time password.
        /// </summary>
        public String TOTP  { get; }

        /// <summary>
        /// Create a new credential pair.
        /// </summary>
        public TOTPCredentials(String Login,
                               String TOTP)
        {
            this.Login = Login;
            this.TOTP  = TOTP;
        }

        /// <inheritdoc />
        public Boolean Equals(TOTPCredentials? other)
            => other is not null &&
               String.Equals(Login, other.Login, StringComparison.Ordinal) &&
               String.Equals(TOTP,  other.TOTP,  StringComparison.Ordinal);

        /// <inheritdoc />
        public override Boolean Equals(Object? obj)
            => obj is TOTPCredentials other && Equals(other);

        /// <inheritdoc />
        public override Int32 GetHashCode()
            => HashCode.Combine(Login, TOTP);

        /// <summary>
        /// Redacts the TOTP token so credentials do not leak into logs.
        /// </summary>
        public override String ToString()
            => $"TOTPCredentials(Login='{Login}', TOTP='<redacted>')";

    }


    /// <summary>
    /// Formats and parses the <c>Authorization: TOTP</c> HTTP authentication scheme
    /// (Open Charging Technology TOTP HTTP Authentication v1.0, section 5):
    /// <c>TOTP login="&lt;b64&gt;", totp="&lt;b64&gt;"</c>.
    /// </summary>
    public static class TOTPAuthorization
    {

        /// <summary>
        /// UTF-8 decoder that throws on invalid byte sequences instead of replacing them with U+FFFD.
        /// </summary>
        private static readonly UTF8Encoding strictUTF8 = new (encoderShouldEmitUTF8Identifier: false,
                                                               throwOnInvalidBytes:             true);

        /// <summary>
        /// Why the given text cannot be the login of an <c>Authorization: TOTP</c>
        /// header, or <see langword="null"/> when it is valid (spec section 5.1).
        /// </summary>
        public static String? WhyNotALogin(String? Login)
        {

            if (Login is null || TOTPGenerator.TrimWhitespace(Login).Length == 0)
                return "it is empty";

            if (TOTPGenerator.ContainsAmbiguousWhitespace(Login))
                return "it contains a next line character (U+0085) or a byte order mark (U+FEFF)";

            return null;

        }

        /// <summary>
        /// Build the canonical <c>Authorization: TOTP</c> header value.
        /// </summary>
        public static String Format(String Login,
                                    String TOTP)
        {

            if (TryFormat(Login, TOTP, out var header))
                return header;

            throw new ArgumentException($"The given login '{Login}' or time-based one-time password is invalid!");

        }

        /// <summary>
        /// Try to build the canonical <c>Authorization: TOTP</c> header value.
        /// </summary>
        public static Boolean TryFormat(String?                        Login,
                                        String?                        TOTP,
                                        [NotNullWhen(true)] out String? Header)
        {

            Header = null;

            if (WhyNotALogin(Login) is not null)
                return false;

            if (String.IsNullOrEmpty(TOTP))
                return false;

            var trimmedLogin = TOTPGenerator.TrimWhitespace(Login!);
            var loginB64     = Convert.ToBase64String(Encoding.UTF8.GetBytes(trimmedLogin));
            var totpB64      = Convert.ToBase64String(Encoding.UTF8.GetBytes(TOTP));

            Header = $"TOTP login=\"{loginB64}\", totp=\"{totpB64}\"";
            return true;

        }

        /// <summary>
        /// Parse an <c>Authorization: TOTP</c> header value.
        /// </summary>
        public static TOTPCredentials Parse(String Header)
        {

            if (TryParse(Header, out var credentials))
                return credentials;

            throw new ArgumentException("The given text representation of a HTTP TOTP Authentication header is invalid!", nameof(Header));

        }

        /// <summary>
        /// Try to parse an <c>Authorization: TOTP</c> header value according to
        /// section 5.1 of the finalized HTTP authentication specification.
        /// </summary>
        public static Boolean TryParse(String?                                    Header,
                                       [NotNullWhen(true)] out TOTPCredentials?   Credentials)
        {

            Credentials = null;

            if (Header is null)
                return false;

            // HTTP OWS (SP / HTAB) only around the field value (RFC 9110 §5.6.3 / spec §5.1).
            var text = Header.Trim(' ', '\t');

            if (text.Length == 0)
                return false;

            var schemeEnd = text.IndexOfAny([ ' ', '\t' ]);

            if (schemeEnd < 0)
                return false;

            if (!String.Equals(text[..schemeEnd], "TOTP", StringComparison.OrdinalIgnoreCase))
                return false;

            if (!TryParseAuthParams(text[schemeEnd..], out var parameters))
                return false;

            if (!parameters.TryGetValue("login", out var loginBase64) ||
                !TryDecodeBase64UTF8(loginBase64, out var login))
            {
                return false;
            }

            if (!parameters.TryGetValue("totp", out var totpBase64) ||
                !TryDecodeBase64UTF8(totpBase64, out var totp))
            {
                return false;
            }

            if (WhyNotALogin(login) is not null)
                return false;

            Credentials = new TOTPCredentials(
                              TOTPGenerator.TrimWhitespace(login),
                              totp
                          );

            return true;

        }

        /// <summary>
        /// RFC 9110 section 5.6.2 token character (tchar).
        /// </summary>
        private static Boolean IsTChar(Char Character)
            => (Character >= '0' && Character <= '9') ||
               (Character >= 'A' && Character <= 'Z') ||
               (Character >= 'a' && Character <= 'z') ||
               Character is '!' or '#' or '$' or '%' or '&' or '\'' or '*' or '+' or '-' or '.' or '^' or '_' or '`' or '|' or '~';

        private static Boolean TryParseAuthParams(String                          Text,
                                                  out Dictionary<String, String>  Parameters)
        {

            Parameters = new Dictionary<String, String>(StringComparer.OrdinalIgnoreCase);

            var i = 0;

            while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                i++;

            if (i >= Text.Length)
                return false;

            while (true)
            {

                var nameStart = i;

                while (i < Text.Length && IsTChar(Text[i]))
                    i++;

                var name = Text[nameStart..i];

                if (name.Length == 0)
                    return false;

                while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                    i++;

                if (i >= Text.Length || Text[i] != '=')
                    return false;

                i++;

                while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                    i++;

                String value;

                if (i < Text.Length && Text[i] == '"')
                {

                    i++;
                    var stringBuilder = new StringBuilder();
                    var closed        = false;

                    while (i < Text.Length)
                    {

                        var character = Text[i++];

                        if (character == '\\' && i < Text.Length)
                            stringBuilder.Append(Text[i++]);

                        else if (character == '"')
                        {
                            closed = true;
                            break;
                        }

                        else
                            stringBuilder.Append(character);

                    }

                    if (!closed)
                        return false;

                    value = stringBuilder.ToString();

                }
                else
                {

                    var valueStart = i;

                    while (i < Text.Length && IsTChar(Text[i]))
                        i++;

                    value = Text[valueStart..i];

                    if (value.Length == 0)
                        return false;

                }

                if (!Parameters.TryAdd(name, value))
                    return false;

                while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                    i++;

                if (i >= Text.Length)
                    break;

                if (Text[i] != ',')
                    return false;

                i++;

                while (i < Text.Length && (Text[i] == ' ' || Text[i] == '\t'))
                    i++;

                // No trailing comma: another auth-param must follow.
                if (i >= Text.Length)
                    return false;

            }

            return true;

        }

        private static Boolean TryDecodeBase64UTF8(String                           Base64,
                                                   [NotNullWhen(true)] out String?  Text)
        {

            Text = null;

            // Convert.FromBase64String() skips whitespace.
            if (Base64.Length == 0 || Base64.Any(Char.IsWhiteSpace))
                return false;

            if (!Base64.EndsWith('='))
                Base64 = Base64.PadRight((Base64.Length + 3) / 4 * 4, '=');

            try
            {
                Text = strictUTF8.GetString(Convert.FromBase64String(Base64));
                return Text.Length > 0;
            }
            catch (Exception e) when (e is FormatException or DecoderFallbackException)
            {
                return false;
            }

        }

    }

}
