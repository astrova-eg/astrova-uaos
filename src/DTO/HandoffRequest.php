<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Structured delegation request validated against SoD and monotonic capability intersection.
 */
readonly class HandoffRequest
{
    public function __construct(
        public string $rootRunId,
        public string $parentRunId,
        public string $taskId,
        public string $sourceAgentId,
        public string $targetAgentId,
        public string $targetRoleAction,
        public CapabilitySet $requestedCapabilities,
        public int $hopDepth,
        public string $reason
    ) {
    }
}
