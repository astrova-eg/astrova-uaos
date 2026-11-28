<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Canonical;

use stdClass;
use UniversalAgentOS\Exceptions\Gate4VerificationException;

/**
 * Streaming JSON lexer enforcing UAOS-JCS-ASCII-V2 decoding invariants before object assembly.
 */
final class CanonicalJsonLexer
{
    private string $bytes = '';
    private int $len = 0;
    private int $pos = 0;

    public function __construct(private readonly CanonicalScalarParser $scalars = new CanonicalScalarParser())
    {
    }

    public function decode(string $rawJson, int $intSize = PHP_INT_SIZE): mixed
    {
        PlatformGuard::assert64BitAndExtensions($intSize);
        if ($rawJson === '' || str_starts_with($rawJson, "\xEF\xBB\xBF") || preg_match('//u', $rawJson) !== 1) {
            throw new Gate4VerificationException('Canonical JSON input is empty, has BOM, or contains invalid UTF-8.');
        }
        $this->bytes = $rawJson;
        $this->len = strlen($rawJson);
        $this->pos = 0;
        $this->skipWs();
        $value = $this->parseValue();
        $this->skipWs();
        if ($this->pos !== $this->len) {
            throw new Gate4VerificationException('Trailing garbage bytes after canonical JSON root value.');
        }
        return $value;
    }

    private function parseValue(): mixed
    {
        if ($this->pos >= $this->len) {
            throw new Gate4VerificationException('Unexpected end of JSON input.');
        }
        return match ($this->bytes[$this->pos]) {
            '{' => $this->parseObject(),
            '[' => $this->parseArray(),
            '"' => $this->scalars->parseString($this->bytes, $this->len, $this->pos, false),
            't' => $this->consumeLiteral('true', true),
            'f' => $this->consumeLiteral('false', false),
            'n' => $this->consumeLiteral('null', null),
            default => $this->scalars->parseInt64($this->bytes, $this->len, $this->pos),
        };
    }

    private function parseObject(): stdClass
    {
        $this->pos++;
        $this->skipWs();
        $obj = new stdClass();
        $seen = [];
        if ($this->pos < $this->len && $this->bytes[$this->pos] === '}') {
            $this->pos++;
            return $obj;
        }
        while (true) {
            $this->skipWs();
            if ($this->pos >= $this->len || $this->bytes[$this->pos] !== '"') {
                throw new Gate4VerificationException('Expected JSON object key string.');
            }
            $key = $this->scalars->parseString($this->bytes, $this->len, $this->pos, true);
            if (array_key_exists($key, $seen)) {
                throw new Gate4VerificationException("DUPLICATE_JSON_KEY: Duplicate decoded key '{$key}'.");
            }
            $seen[$key] = true;
            $this->skipWs();
            $this->expectChar(':');
            $this->skipWs();
            $obj->{$key} = $this->parseValue();
            $this->skipWs();
            if ($this->pos < $this->len && $this->bytes[$this->pos] === ',') {
                $this->pos++;
                continue;
            }
            $this->expectChar('}');
            return $obj;
        }
    }

    /** @return array<int, mixed> */
    private function parseArray(): array
    {
        $this->pos++;
        $this->skipWs();
        $list = [];
        if ($this->pos < $this->len && $this->bytes[$this->pos] === ']') {
            $this->pos++;
            return $list;
        }
        while (true) {
            $this->skipWs();
            $list[] = $this->parseValue();
            $this->skipWs();
            if ($this->pos < $this->len && $this->bytes[$this->pos] === ',') {
                $this->pos++;
                continue;
            }
            $this->expectChar(']');
            return $list;
        }
    }

    private function consumeLiteral(string $literal, mixed $value): mixed
    {
        $litLen = strlen($literal);
        if (substr($this->bytes, $this->pos, $litLen) !== $literal) {
            throw new Gate4VerificationException("Invalid JSON literal expected '{$literal}'.");
        }
        $this->pos += $litLen;
        return $value;
    }

    private function skipWs(): void
    {
        while ($this->pos < $this->len && in_array($this->bytes[$this->pos], [' ', "\t", "\n", "\r"], true)) {
            $this->pos++;
        }
    }

    private function expectChar(string $char): void
    {
        if ($this->pos >= $this->len || $this->bytes[$this->pos] !== $char) {
            throw new Gate4VerificationException("Expected '{$char}' in canonical JSON.");
        }
        $this->pos++;
    }
}
