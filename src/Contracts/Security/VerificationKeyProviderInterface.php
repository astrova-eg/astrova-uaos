<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Security;

use UniversalAgentOS\DTO\TrustedEd25519Key;

/**
 * Authoritative read-only Ed25519 verification key provider.
 * Private human signing keys are strictly excluded from runtime execution.
 */
interface VerificationKeyProviderInterface
{
    public function getPublicKey(string $keyId): TrustedEd25519Key;

    public function getActivePublicKey(string $keyId): TrustedEd25519Key;

    public function isKeyUsableAt(string $keyId, int $anchoredEpochUtc): bool;

    /**
     * @return array<string, TrustedEd25519Key>
     */
    public function listTrustedKeys(): array;
}
