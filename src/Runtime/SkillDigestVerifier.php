<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Verifies cryptographic SHA-256 checksums of canonical skill files before prompt injection.
 */
final class SkillDigestVerifier
{
    /** @param array<string, mixed> $metadata */
    public function verifyAndRead(string $filePath, array $metadata): string
    {
        $expected = strtolower(trim((string)($metadata['sha256'] ?? '')));
        if (!preg_match('/^[a-f0-9]{64}$/', $expected)) {
            $id = (string)($metadata['id'] ?? basename($filePath));
            throw new GovernanceViolationException("Skill '{$id}' lacks valid SHA-256 digest in canonical registry.");
        }
        if (!is_file($filePath) || !is_readable($filePath)) {
            throw new GovernanceViolationException("Canonical skill file missing or unreadable: {$filePath}");
        }
        $actual = hash_file('sha256', $filePath);
        if (!is_string($actual) || !hash_equals($expected, strtolower($actual))) {
            $id = (string)($metadata['id'] ?? basename($filePath));
            throw new GovernanceViolationException("Skill file integrity check failed (SHA-256 mismatch) for '{$id}'.");
        }
        $content = file_get_contents($filePath);
        if (!is_string($content)) {
            throw new GovernanceViolationException("Unable to read canonical skill file: {$filePath}");
        }
        return $content;
    }
}
