<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;

/**
 * Cross-process trust-anchor client binding runner checkpoints to uaos_audit and WORM storage (REM-F-02).
 */
interface AuditTrustAnchorInterface
{
    /**
     * Submits a checkpoint to uaos_audit and verifies the returned Ed25519 receipt.
     *
     * @throws \UniversalAgentOS\Exceptions\AuditAnchorUnavailableException
     * @throws \UniversalAgentOS\Exceptions\AuditTamperException
     */
    public function anchorCheckpoint(
        AuditAnchorSubmission $submission,
        bool $strictSync = true
    ): AuditCheckpointReceipt;

    /**
     * Reconciles local run history against anchored checkpoints and replication status.
     *
     * @throws \UniversalAgentOS\Exceptions\AuditTamperException
     */
    public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport;
}
