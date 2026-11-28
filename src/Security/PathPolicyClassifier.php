<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use UniversalAgentOS\DTO\PathPolicyClass;

/**
 * Enforces mutually exclusive B-05 path policy precedence: ABSOLUTE_DENY > GATE4_FILE_SENSITIVE > WORKSPACE_WRITABLE.
 */
final class PathPolicyClassifier
{
    private const ABSOLUTE_DENY_PREFIXES = [
        '.agent-os/.secrets',
        '.agent-os/state',
        '.agent-os/audit',
        '.agent-os/governance',
        '.agent-os/research',
        '.git',
        'vendor',
        'node_modules',
    ];

    private const ABSOLUTE_DENY_EXACT = [
        'composer.lock',
        'package-lock.json',
        'yarn.lock',
        'pnpm-lock.yaml',
        'bun.lockb',
    ];

    private const GATE4_SENSITIVE_EXACT = [
        '.agent-os/config.json',
        '.agent-os/project-profile.json',
        'composer.json',
        'routes/console.php',
        'bootstrap/providers.php',
    ];

    private const GATE4_SENSITIVE_PREFIXES = [
        '.agent-os/config',
        'config',
        'database/migrations',
        'app/http/middleware',
    ];

    public function classifyRelative(string $relSlashPath): string
    {
        $rel = strtolower(trim($relSlashPath, '/'));
        if ($rel === '') {
            return PathPolicyClass::ABSOLUTE_DENY;
        }

        if ($this->isAbsoluteDeny($rel)) {
            return PathPolicyClass::ABSOLUTE_DENY;
        }

        if (in_array($rel, self::GATE4_SENSITIVE_EXACT, true)) {
            return PathPolicyClass::GATE4_FILE_SENSITIVE;
        }
        foreach (self::GATE4_SENSITIVE_PREFIXES as $prefix) {
            if ($rel === $prefix || str_starts_with($rel, $prefix . '/')) {
                return PathPolicyClass::GATE4_FILE_SENSITIVE;
            }
        }

        return PathPolicyClass::WORKSPACE_WRITABLE;
    }

    private function isAbsoluteDeny(string $rel): bool
    {
        foreach (self::ABSOLUTE_DENY_PREFIXES as $prefix) {
            if ($rel === $prefix || str_starts_with($rel, $prefix . '/')) {
                return true;
            }
        }
        if (in_array($rel, self::ABSOLUTE_DENY_EXACT, true)) {
            return true;
        }
        $basename = basename($rel);
        if ($basename === '.env' || (str_starts_with($basename, '.env.') && $basename !== '.env.example')) {
            return true;
        }
        if (str_contains($rel, '/.git/') || str_ends_with($rel, '/.git')) {
            return true;
        }
        return false;
    }
}
