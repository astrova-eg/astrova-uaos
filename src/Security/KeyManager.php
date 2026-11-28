<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\KeyConfigurationException;

/**
 * Legacy symmetric Gate 4 key manager permanently retired under REM-A-01 (B-08).
 * Symmetric Gate 4 key generation and environment secret fallbacks fail closed.
 */
class KeyManager
{
    public function __construct(private readonly PathResolverInterface $pathResolver)
    {
    }

    public function generateKey(string $kid = 'default'): never
    {
        throw new KeyConfigurationException(
            'Symmetric Gate 4 key generation is permanently retired; use offline Ed25519 keys.',
            KeyConfigurationException::CODE_LEGACY_RETIRED
        );
    }

    public function getKey(string $kid = 'default'): never
    {
        throw new KeyConfigurationException(
            'Symmetric Gate 4 secret lookup (gate4-*.key / env) is permanently retired; use VerificationKeyProviderInterface.',
            KeyConfigurationException::CODE_LEGACY_RETIRED
        );
    }

    public function revokeKey(string $kid): bool
    {
        return false;
    }
}
