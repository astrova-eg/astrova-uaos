<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Immutable attenuated capability set for delegation and SoD containment (REM-B-04).
 */
readonly class CapabilitySet
{
    /**
     * @param array<int, string> $actions
     * @param array<int, string> $writablePrefixes
     * @param array<int, string> $allowedMcpServers
     */
    public function __construct(
        public int $maxAuthorityTier,
        public array $actions = [],
        public array $writablePrefixes = [],
        public array $allowedMcpServers = [],
        public bool $canIssueGateActions = false
    ) {
    }
}
