<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Verified canonical agent persona, department charter, and allowed skills context (REM-H-01).
 */
readonly class LoadedAgentContext
{
    /**
     * @param array<int, array<string, mixed>> $allowedSkills
     * @param array<string, mixed> $projectProfile
     * @param array<string, mixed> $agentMetadata
     */
    public function __construct(
        public string $agentId,
        public string $departmentId,
        public string $agentSpecMarkdown,
        public string $departmentCharterMarkdown,
        public array $allowedSkills = [],
        public array $projectProfile = [],
        public array $agentMetadata = []
    ) {
    }
}
