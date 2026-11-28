<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Audit;

use UniversalAgentOS\DTO\ReconciliationReport;

/**
 * Crash-recovery reconciler reclaiming expired outbox leases and detecting tamper conflicts (REM-H-02).
 */
interface ResultAuditReconcilerInterface
{
    /**
     * @throws \UniversalAgentOS\Exceptions\PersistenceCorruptionException
     * @throws \UniversalAgentOS\Exceptions\AuditTamperException
     */
    public function recoverAndReconcile(?string $runId = null): ReconciliationReport;
}
