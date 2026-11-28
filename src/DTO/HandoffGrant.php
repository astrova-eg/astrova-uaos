<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Approved and persisted delegation lineage record stored in uaos_handoffs.
 */
readonly class HandoffGrant
{
    public function __construct(
        public string $handoffId,
        public string $rootRunId,
        public string $parentRunId,
        public string $childRunId,
        public string $sourceAgentId,
        public string $targetAgentId,
        public CapabilitySet $effectiveCapabilities,
        public int $hopDepth,
        public string $issuedAtUtc,
        public string $status = 'ACTIVE'
    ) {
    }
}
