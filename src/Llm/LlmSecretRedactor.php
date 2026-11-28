<?php

declare(strict_types=1);

namespace UniversalAgentOS\Llm;

/**
 * Scrubs API keys, bearer headers, query credentials, and raw secrets from logs and exceptions (REM-B-01).
 */
final class LlmSecretRedactor
{
    private const PATTERNS = [
        '/\b(Bearer\s+)[A-Za-z0-9._-]{8,}/i' => '$1[REDACTED]',
        '/((?:x-api-key|x-goog-api-key|authorization)\s*[:=]\s*)([^\s,;]+)/i' => '$1[REDACTED]',
        '/([?&](?:key|api_key|token|secret)=)[^&\s]+/i' => '$1[REDACTED]',
        '/\b(?:sk-(?:ant|proj|live)-[A-Za-z0-9_-]{10,}|sk-[A-Za-z0-9_-]{16,}|AIzaSy[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{16,})\b/' => '[REDACTED_KEY]',
    ];

    /** @param array<int, string> $knownSecrets */
    public function scrub(string $text, array $knownSecrets = []): string
    {
        $clean = $text;
        foreach ($knownSecrets as $secret) {
            if ($secret !== '' && strlen($secret) >= 4) {
                $clean = str_replace($secret, '[REDACTED_SECRET]', $clean);
            }
        }
        foreach (self::PATTERNS as $regex => $rep) {
            $clean = (string)preg_replace($regex, $rep, $clean);
        }
        return $clean;
    }

    /** @param array<string, string> $headers @return array<string, string> */
    public function scrubHeaders(array $headers): array
    {
        $out = [];
        foreach ($headers as $k => $v) {
            $lower = strtolower((string)$k);
            $out[(string)$k] = in_array($lower, ['authorization', 'x-api-key', 'x-goog-api-key', 'proxy-authorization'], true)
                ? '[REDACTED]' : $this->scrub((string)$v);
        }
        return $out;
    }
}
