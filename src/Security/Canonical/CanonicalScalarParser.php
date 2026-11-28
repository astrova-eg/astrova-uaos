<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Canonical;

use Normalizer;
use UniversalAgentOS\Exceptions\Gate4VerificationException;

/**
 * Parses canonical JSON strings (with escape/surrogate decoding & NFC checks) and int64 scalars.
 */
final class CanonicalScalarParser
{
    public function parseString(string $bytes, int $len, int &$pos, bool $isKey): string
    {
        $pos++;
        $out = '';
        while ($pos < $len) {
            $ch = $bytes[$pos];
            if ($ch === '"') {
                $pos++;
                if ($isKey && (trim($out) === '' || preg_match('/^[\x20-\x7E]+$/', $out) !== 1)) {
                    throw new Gate4VerificationException('Object keys must be non-empty printable US-ASCII.');
                }
                if (preg_match('/[\x80-\xFF]/', $out) === 1 && !Normalizer::isNormalized($out, Normalizer::FORM_C)) {
                    throw new Gate4VerificationException('Non-ASCII UTF-8 strings must be in Unicode NFC form.');
                }
                return $out;
            }
            if (ord($ch) < 0x20) {
                throw new Gate4VerificationException('Unescaped C0 control byte in JSON string.');
            }
            if ($ch !== '\\') {
                $out .= $ch;
                $pos++;
                continue;
            }
            $out .= $this->decodeEscape($bytes, $len, $pos);
        }
        throw new Gate4VerificationException('Unterminated JSON string literal.');
    }

    public function parseInt64(string $bytes, int $len, int &$pos): int
    {
        if (preg_match('/\G(-?(?:0|[1-9][0-9]*))/', $bytes, $m, 0, $pos) !== 1) {
            throw new Gate4VerificationException('Invalid canonical JSON number or token.');
        }
        $lexeme = $m[1];
        $pos += strlen($lexeme);
        if ($pos < $len && in_array($bytes[$pos], ['.', 'e', 'E'], true)) {
            throw new Gate4VerificationException('Floating-point or exponential numbers are prohibited in UAOS-JCS-ASCII-V2.');
        }
        if ($lexeme === '-0') {
            throw new Gate4VerificationException('Negative zero (-0) is prohibited.');
        }
        if ($lexeme === '-9223372036854775808') {
            return PHP_INT_MIN;
        }
        $unsigned = ltrim($lexeme, '-');
        if (strlen($unsigned) > 19 || (strlen($unsigned) === 19 && strcmp($unsigned, '9223372036854775807') > 0)) {
            throw new Gate4VerificationException('Integer exceeds signed 64-bit bounds.');
        }
        return (int)$lexeme;
    }

    private function decodeEscape(string $bytes, int $len, int &$pos): string
    {
        $pos++;
        if ($pos >= $len) {
            throw new Gate4VerificationException('Incomplete JSON escape sequence.');
        }
        $esc = $bytes[$pos++];
        return match ($esc) {
            '"', '\\', '/' => $esc,
            'b' => "\x08",
            'f' => "\x0C",
            'n' => "\n",
            'r' => "\r",
            't' => "\t",
            'u' => $this->decodeUnicodeEscape($bytes, $len, $pos),
            default => throw new Gate4VerificationException("Invalid JSON escape '\\{$esc}'."),
        };
    }

    private function decodeUnicodeEscape(string $bytes, int $len, int &$pos): string
    {
        $hex = substr($bytes, $pos, 4);
        if (strlen($hex) !== 4 || !ctype_xdigit($hex)) {
            throw new Gate4VerificationException('Malformed \\uXXXX JSON escape.');
        }
        $pos += 4;
        $cp = (int)hexdec($hex);
        if ($cp >= 0xDC00 && $cp <= 0xDFFF) {
            throw new Gate4VerificationException('Unpaired low UTF-16 surrogate in JSON escape.');
        }
        if ($cp >= 0xD800 && $cp <= 0xDBFF) {
            if (substr($bytes, $pos, 2) !== '\\u') {
                throw new Gate4VerificationException('Unpaired high UTF-16 surrogate in JSON escape.');
            }
            $pos += 2;
            $lowHex = substr($bytes, $pos, 4);
            if (strlen($lowHex) !== 4 || !ctype_xdigit($lowHex)) {
                throw new Gate4VerificationException('Malformed low UTF-16 surrogate escape.');
            }
            $pos += 4;
            $low = (int)hexdec($lowHex);
            if ($low < 0xDC00 || $low > 0xDFFF) {
                throw new Gate4VerificationException('Invalid low UTF-16 surrogate range.');
            }
            $cp = 0x10000 + (($cp - 0xD800) << 10) + ($low - 0xDC00);
        }
        $chr = mb_chr($cp, 'UTF-8');
        if ($chr === false) {
            throw new Gate4VerificationException('Failed decoding Unicode codepoint.');
        }
        return $chr;
    }
}
