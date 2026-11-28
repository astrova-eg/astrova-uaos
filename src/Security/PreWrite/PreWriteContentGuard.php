<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\PreWrite;

use UniversalAgentOS\Contracts\PreWriteContentGuardInterface;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Blocks secret literals, private PEM keys, oversize writes, NUL corruption, and polyglots pre-write (REM-E-04).
 */
final class PreWriteContentGuard implements PreWriteContentGuardInterface
{
    public const MAX_WRITE_BYTES = 10485760; // 10 MiB

    private const SECRET_PATTERNS = [
        'PRIVATE_KEY_PEM' => '/-----BEGIN\s+(?:[A-Z0-9]+\s+)?PRIVATE\s+KEY-----/',
        'STRIPE_LIVE_KEY' => '/\bsk_live_[0-9A-Za-z]{16,}\b/',
        'OPENAI_KEY' => '/\bsk-(?:proj|ant|live)-[0-9A-Za-z_-]{16,}\b/',
        'GITHUB_PAT' => '/\b(?:ghp|gho|ghu|ghs)_[0-9A-Za-z]{20,}\b/',
        'GITLAB_PAT' => '/\bglpat-[0-9A-Za-z_-]{16,}\b/',
        'AWS_ACCESS_KEY' => '/\bAKIA[0-9A-Z]{16}\b/',
        'GOOGLE_API_KEY' => '/\bAIzaSy[0-9A-Za-z_-]{20,}\b/',
        'RAW_GATE4_SECRET' => '/\b(?:AGENT_OS_GATE4_SECRET|CORE_GATE4_HUMAN_SECRET)\s*=\s*\S+/',
        'RAW_SIGNING_FIELD' => '/"secret_key_b64"\s*:\s*"[A-Za-z0-9+\/=]{24,}"/',
    ];

    private const TEXT_EXTENSIONS = ['php', 'blade', 'json', 'md', 'txt', 'yaml', 'yml', 'xml', 'css', 'js', 'ts', 'ps1', 'sh', 'sql'];
    private const IMAGE_POLYGLOT_EXTS = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'pdf', 'svg'];

    public function assertSafeContent(string $relativePath, string $bytes): void
    {
        if (strlen($bytes) > self::MAX_WRITE_BYTES) {
            throw new GovernanceViolationException("OVERSIZED_WRITE_PAYLOAD: Write exceeds 10 MiB ceiling for '{$relativePath}'.");
        }
        if (str_starts_with($bytes, "\x7FELF") || str_starts_with($bytes, "MZ\x90\x00")) {
            throw new GovernanceViolationException("PREWRITE_BINARY_EXECUTABLE_DENIED: Refusing executable binary payload at '{$relativePath}'.");
        }
        $ext = strtolower(pathinfo($relativePath, PATHINFO_EXTENSION));
        if (in_array($ext, self::TEXT_EXTENSIONS, true) && str_contains($bytes, "\0")) {
            throw new GovernanceViolationException("PREWRITE_NULL_BYTE_DENIED: NUL byte rejected inside text file '{$relativePath}'.");
        }
        if (in_array($ext, self::IMAGE_POLYGLOT_EXTS, true) && preg_match('/<\?(?:php|=)/i', $bytes) === 1) {
            throw new GovernanceViolationException("PREWRITE_POLYGLOT_DENIED: Embedded PHP script detected inside asset '{$relativePath}'.");
        }
        foreach (self::SECRET_PATTERNS as $code => $regex) {
            if (preg_match($regex, $bytes) === 1) {
                throw new GovernanceViolationException("PREWRITE_SECRET_EXPOSURE_DENIED ({$code}): Refusing secret material write into '{$relativePath}'.");
            }
        }
    }
}
