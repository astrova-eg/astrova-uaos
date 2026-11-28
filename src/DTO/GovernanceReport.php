<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Deterministic 4-tier file-size, Blade, and host decoupling governance report (REM-C-04).
 */
readonly class GovernanceReport
{
    /**
     * @param array<int, array<string, mixed>> $violations
     * @param array<int, array<string, mixed>> $advisories
     * @param array<int, array<string, mixed>> $couplingViolations
     * @param array<string, int> $tierCounts
     */
    public function __construct(
        public bool $passed,
        public int $filesScanned,
        public array $violations = [],
        public array $advisories = [],
        public array $couplingViolations = [],
        public array $tierCounts = []
    ) {
    }
}
