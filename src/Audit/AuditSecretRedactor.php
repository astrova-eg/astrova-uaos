<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit;

use Normalizer;

/**
 * Redacts credentials, bearer tokens, private keys, and query secrets from audit telemetry.
 */
final class AuditSecretRedactor
{
    private const SENSITIVE_KEY_PATTERNS = [
        'password', 'secret', 'token', 'bearer', 'api_key', 'access_token',
        'client_secret', 'private_key', 'secret_key', 'auth_key', 'access_key',
        'encryption_key', 'llm_key', 'hmac', 'credential',
    ];

    public function sanitizeForAudit(mixed $data): mixed
    {
        if (is_array($data)) {
            if ($data === [] || array_is_list($data)) {
                return array_map(fn (mixed $item): mixed => $this->sanitizeForAudit($item), $data);
            }
            return $this->sanitizeAssoc($data);
        }
        if (is_string($data)) {
            return $this->sanitizeString($data);
        }
        if (is_float($data)) {
            return rtrim(rtrim(sprintf('%.6F', $data), '0'), '.') ?: '0';
        }
        if (is_int($data) || is_bool($data) || $data === null) {
            return $data;
        }
        return $this->sanitizeString((string)json_encode($data));
    }

    /**
     * @param array<mixed, mixed> $assoc
     * @return array<string, mixed>
     */
    public function sanitizeAssoc(array $assoc): array
    {
        $cleaned = [];
        foreach ($assoc as $k => $v) {
            $keyStr = trim((string)preg_replace('/[^\x20-\x7E]/', '_', (string)$k));
            if ($keyStr === '') {
                $keyStr = '_';
            }
            $cleaned[$keyStr] = $this->isSensitiveKey($keyStr)
                ? '[REDACTED]'
                : $this->sanitizeForAudit($v);
        }
        return $cleaned;
    }

    public function sanitizeString(string $input): string
    {
        $clean = mb_scrub($input, 'UTF-8');
        if (preg_match('/[\x80-\xFF]/', $clean) === 1 && class_exists(Normalizer::class)) {
            $normalized = Normalizer::normalize($clean, Normalizer::FORM_C);
            if (is_string($normalized)) {
                $clean = $normalized;
            }
        }
        $clean = (string)preg_replace('/(bearer\s+)[A-Za-z0-9_\-\.]{8,}/i', '$1[REDACTED]', $clean);
        $clean = (string)preg_replace('/(https?:\/\/[^\/\s:]+:)[^@\s]+@/i', '$1[REDACTED]@', $clean);
        $clean = (string)preg_replace('/([?&](?:api_key|key|token|access_token)=)[^&#\s]+/i', '$1[REDACTED]', $clean);
        return (string)preg_replace(
            '/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/',
            '[REDACTED_PRIVATE_KEY]',
            $clean
        );
    }

    private function isSensitiveKey(string $key): bool
    {
        $lower = strtolower($key);
        if ($lower === 'key' || $lower === 'auth') {
            return true;
        }
        foreach (self::SENSITIVE_KEY_PATTERNS as $pattern) {
            if (str_contains($lower, $pattern)) {
                return true;
            }
        }
        return false;
    }
}
