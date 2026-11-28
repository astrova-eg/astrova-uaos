<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Models;

use InvalidArgumentException;

/**
 * Validates Research source auth profiles and enforces strict secret hygiene (zero inline credentials).
 */
final class SourceAuthValidator
{
    private const ALLOWED_AUTH_KEYS = ['requires_auth', 'auth_type', 'env_var_key'];
    private const DISALLOWED_PREFIXES = ['GHP_', 'GLPAT_', 'SK_LIVE_', 'SK_TEST_', 'EYJ0', 'EYJH', 'AIZASY'];

    /** @param array<string, mixed> $authProfile */
    public static function validateProfile(array $authProfile): void
    {
        foreach (array_keys($authProfile) as $k) {
            if (!in_array($k, self::ALLOWED_AUTH_KEYS, true)) {
                throw new InvalidArgumentException("auth_profile contains forbidden arbitrary or secret field '{$k}'. Only requires_auth, auth_type, and env_var_key are permitted.");
            }
        }
        $requiresAuth = $authProfile['requires_auth'] ?? false;
        if (!is_bool($requiresAuth)) {
            throw new InvalidArgumentException('auth_profile.requires_auth must be a boolean.');
        }
        $authType = $authProfile['auth_type'] ?? 'none';
        if ($requiresAuth) {
            if ($authType === 'none') {
                throw new InvalidArgumentException("auth_profile requires_auth=true forbids auth_type='none'.");
            }
            if (!isset($authProfile['env_var_key']) || !is_string($authProfile['env_var_key']) || trim($authProfile['env_var_key']) === '') {
                throw new InvalidArgumentException('auth_profile requires a valid non-empty env_var_key when requires_auth=true.');
            }
            self::assertValidEnvVarReference(trim($authProfile['env_var_key']));
            return;
        }
        if ($authType !== 'none') {
            throw new InvalidArgumentException("auth_profile requires_auth=false forces auth_type='none', got '{$authType}'.");
        }
        if (isset($authProfile['env_var_key']) && $authProfile['env_var_key'] !== null && $authProfile['env_var_key'] !== '') {
            throw new InvalidArgumentException('auth_profile requires_auth=false forbids env_var_key.');
        }
    }

    public static function assertValidEnvVarReference(string $envKey): void
    {
        if (!preg_match('/^[A-Z][A-Z0-9_]{1,63}$/', $envKey)) {
            throw new InvalidArgumentException("auth_profile.env_var_key must match ^[A-Z][A-Z0-9_]{1,63}$, got: '{$envKey}'.");
        }
        if (ctype_xdigit($envKey) && strlen($envKey) >= 24) {
            throw new InvalidArgumentException('auth_profile.env_var_key appears to be a raw hexadecimal secret/hash value.');
        }
        foreach (self::DISALLOWED_PREFIXES as $prefix) {
            if (str_starts_with($envKey, $prefix)) {
                throw new InvalidArgumentException("auth_profile.env_var_key contains raw credential prefix '{$prefix}'.");
            }
        }
        if (strlen($envKey) >= 24 && !str_contains($envKey, '_')) {
            throw new InvalidArgumentException('auth_profile.env_var_key appears to be a raw secret/token value.');
        }
    }
}
