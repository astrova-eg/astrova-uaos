<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

/**
 * Value object representing an authorization request submitted to Gate 4.
 */
readonly class Gate4Request
{
    /**
     * @param array<int, string> $targetArtifacts
     * @param array<string, string> $prerequisiteArtifacts
     * @param array<string, mixed> $operationDetails
     */
    public function __construct(
        public string $projectId,
        public string $projectRoot,
        public string $taskId,
        public int $stage = 10,
        public int $clearedStage = 10,
        public string $operation = 'STAGE_ADVANCE',
        public array $targetArtifacts = [],
        public array $prerequisiteArtifacts = [],
        public int $ttlSeconds = 3600,
        public string $runId = '',
        public string $agentId = '',
        public string $environmentFp = '',
        public array $operationDetails = []
    ) {
    }
}
