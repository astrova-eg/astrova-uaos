<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Closure;

use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\Exceptions\AuditTamperException;

/**
 * Reconciles local uaos_audit_log sequence/head against SYSTEM_ANCHOR & remote WORM replication (REM-G-03 / HD-01).
 */
final class WormReconciliationVerifier
{
    public function __construct(private readonly AuditTrustAnchorInterface $trustAnchor)
    {
    }

    public function verifyParity(string $runId): AnchorConsistencyReport
    {
        $report = $this->trustAnchor->verifyAnchoredHistory($runId);
        if (!$report->valid || $report->failureCode === 'HARD_LOCK') {
            throw new AuditTamperException("WORM reconciliation blocked: anchor invalid or HARD_LOCK ({$report->failureCode}).");
        }
        if ($report->hasUnanchoredTail) {
            throw new AuditTamperException("WORM reconciliation blocked [UNANCHORED_TAIL]: local={$report->highestLocalSeq}, anchored={$report->highestAnchoredSeq}.");
        }
        if (!$report->remoteReplicated) {
            throw new AuditTamperException("WORM reconciliation blocked [REMOTE_WORM_UNREPLICATED] for run '{$runId}'.");
        }
        return $report;
    }
}
