<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

readonly class M2mHmacKeySlot
{
    public const STATE_UNPROVISIONED = 'UNPROVISIONED';
    public const STATE_ACTIVE = 'ACTIVE';
    public const STATE_GRACE_RETIRED = 'GRACE_RETIRED';
    public const STATE_EXPIRED = 'EXPIRED';
    public const STATE_COMPROMISED_REVOKED = 'COMPROMISED_REVOKED';

    public function __construct(
        public string $kid,
        public string $secretRawBytes,
        public string $purpose,
        public string $channel,
        public string $projectHash,
        public string $projectSha256,
        public string $state,
        public int $validFromUtc,
        public int $validUntilUtc
    ) {
    }

    public function isUsableAt(int $nowUtc): bool
    {
        if ($this->state !== self::STATE_ACTIVE && $this->state !== self::STATE_GRACE_RETIRED) {
            return false;
        }
        return $nowUtc >= $this->validFromUtc && $nowUtc <= $this->validUntilUtc;
    }
}
