<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Crash-recovery reconciliation summary produced by ResultAuditReconcilerInterface.
 */
readonly class ReconciliationReport
{
    /**
     * @param array<int, string> $findings
     */
    public function __construct(
        public int $reclaimedLeases,
        public int $promotedConfirmed,
        public int $requeuedPending,
        public int $hardLockedConflicts,
        public array $findings = []
    ) {
    }
}
