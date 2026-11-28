<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Canonical;

use Normalizer;
use stdClass;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\Exceptions\Gate4VerificationException;

/**
 * Deterministic UAOS-JCS-ASCII-V2 canonical JSON codec preserving {} vs [] and int64 semantics.
 */
final class CanonicalJsonCodec
{
    public function __construct(private readonly CanonicalJsonLexer $lexer = new CanonicalJsonLexer())
    {
    }

    public function decode(string $rawJson, int $intSize = PHP_INT_SIZE): mixed
    {
        return $this->lexer->decode($rawJson, $intSize);
    }

    public function encode(mixed $value, int $intSize = PHP_INT_SIZE): string
    {
        PlatformGuard::assert64BitAndExtensions($intSize);

        if ($value === null) {
            return 'null';
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if (is_int($value)) {
            return (string)$value;
        }
        if (is_float($value)) {
            throw new Gate4VerificationException('Floating-point values are prohibited in UAOS-JCS-ASCII-V2.');
        }
        if (is_string($value)) {
            return $this->encodeString($value);
        }
        if ($value instanceof JsonObjectMap) {
            return $this->encodeObjectEntries($value->toArray());
        }
        if ($value instanceof stdClass) {
            return $this->encodeObjectVars($value);
        }
        if (is_array($value)) {
            if (!array_is_list($value)) {
                throw new Gate4VerificationException(
                    'Associative PHP arrays are ambiguous; pass stdClass or JsonObjectMap for JSON objects.'
                );
            }
            $encoded = [];
            foreach ($value as $item) {
                $encoded[] = $this->encode($item, $intSize);
            }
            return '[' . implode(',', $encoded) . ']';
        }

        throw new Gate4VerificationException('Unsupported type for canonical JSON encoding.');
    }

    /**
     * @param array<string, mixed> $map
     */
    public function encodeObjectMap(array $map, int $intSize = PHP_INT_SIZE): string
    {
        PlatformGuard::assert64BitAndExtensions($intSize);
        return $this->encodeObjectEntries($map);
    }

    private function encodeObjectVars(stdClass $obj): string
    {
        $entries = [];
        foreach (get_object_vars($obj) as $k => $v) {
            $entries[(string)$k] = $v;
        }
        return $this->encodeObjectEntries($entries);
    }

    /**
     * @param array<string, mixed> $entries
     */
    private function encodeObjectEntries(array $entries): string
    {
        $normalized = [];
        foreach ($entries as $key => $val) {
            $keyStr = (string)$key;
            if (trim($keyStr) === '' || preg_match('/^[\x20-\x7E]+$/', $keyStr) !== 1) {
                throw new Gate4VerificationException("Invalid canonical object key '{$keyStr}'.");
            }
            $normalized[$keyStr] = $val;
        }
        uksort($normalized, static fn (string $a, string $b): int => strcmp($a, $b));
        $parts = [];
        foreach ($normalized as $k => $v) {
            $parts[] = $this->encodeString($k) . ':' . $this->encode($v);
        }
        return '{' . implode(',', $parts) . '}';
    }

    private function encodeString(string $value): string
    {
        if (preg_match('//u', $value) !== 1) {
            throw new Gate4VerificationException('Cannot encode invalid UTF-8 string.');
        }
        if (preg_match('/[\x80-\xFF]/', $value) === 1 && !Normalizer::isNormalized($value, Normalizer::FORM_C)) {
            throw new Gate4VerificationException('Non-ASCII string must be NFC-normalized prior to encoding.');
        }
        $out = '"';
        $len = strlen($value);
        for ($i = 0; $i < $len; $i++) {
            $byte = $value[$i];
            $ord = ord($byte);
            if ($byte === '"') {
                $out .= '\\"';
            } elseif ($byte === '\\') {
                $out .= '\\\\';
            } elseif ($ord < 0x20) {
                $out .= match ($byte) {
                    "\x08" => '\\b',
                    "\x0C" => '\\f',
                    "\n" => '\\n',
                    "\r" => '\\r',
                    "\t" => '\\t',
                    default => sprintf('\\u%04x', $ord),
                };
            } else {
                $out .= $byte;
            }
        }
        return $out . '"';
    }
}
