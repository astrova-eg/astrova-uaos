<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

readonly class TrustedEd25519Key
{
    public function __construct(
        public string $keyId,
        public string $algorithm,
        public string $purpose,
        public string $publicKeyRawBytes,
        public string $status,
        public ?int $validFromUtc = null,
        public ?int $revokedAtUtc = null
    ) {
    }

    public function isRevoked(): bool
    {
        return $this->status === 'revoked';
    }

    public function isActive(): bool
    {
        return $this->status === 'active';
    }
}
