<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Aggregated result across all planned verification categories for a run.
 */
readonly class VerificationSuiteSummary
{
    /**
     * @param array<int, VerificationRunResult> $results
     * @param array<int, string> $blockingFailures
     */
    public function __construct(
        public string $runId,
        public bool $allPassed,
        public array $results,
        public array $blockingFailures = []
    ) {
    }
}
