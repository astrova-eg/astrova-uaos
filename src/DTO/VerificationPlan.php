<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Verification plan specifying ordered categories and failure thresholds for a run.
 */
readonly class VerificationPlan
{
    /**
     * @param array<int, VerificationCategory> $categories
     * @param array<string, mixed> $projectProfile
     */
    public function __construct(
        public string $runId,
        public string $projectRoot,
        public array $categories,
        public array $projectProfile = [],
        public int $perCategoryTimeoutMs = 60000
    ) {
    }
}
