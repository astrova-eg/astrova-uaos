<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Policy decision outcome returned by AuthorityPolicyInterface (REM-C-01).
 */
readonly class AuthorityDecision
{
    /**
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        public bool $allowed,
        public string $agentId,
        public string $action,
        public string $reasonCode,
        public string $reason,
        public int $authorityTier = 0,
        public array $metadata = []
    ) {
    }

    /**
     * @param array<string, mixed> $metadata
     */
    public static function allow(
        string $agentId,
        string $action,
        int $tier,
        string $reason = 'Permitted by authority policy.',
        array $metadata = []
    ): self {
        return new self(true, $agentId, $action, 'AUTHORIZED', $reason, $tier, $metadata);
    }

    /**
     * @param array<string, mixed> $metadata
     */
    public static function deny(
        string $agentId,
        string $action,
        string $reasonCode,
        string $reason,
        int $tier = 0,
        array $metadata = []
    ): self {
        return new self(false, $agentId, $action, $reasonCode, $reason, $tier, $metadata);
    }
}
