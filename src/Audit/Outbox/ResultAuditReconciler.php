<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit\Outbox;

use PDO;
use UniversalAgentOS\Contracts\Audit\ResultAuditReconcilerInterface;
use UniversalAgentOS\Contracts\AuditChainVerifierInterface;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\ReconciliationReport;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;
use UniversalAgentOS\Persistence\OutboxSchemaMigrator;

/**
 * Reclaims expired DISPATCHING outbox leases, promotes idempotent audit hits, and detects orphan/tamper anomalies (REM-H-02).
 */
final class ResultAuditReconciler implements ResultAuditReconcilerInterface
{
    public function __construct(
        private readonly PDO $pdo,
        private readonly AuditChainVerifierInterface $chainVerifier,
        private readonly ?AuditTrustAnchorInterface $trustAnchor = null
    ) {
        OutboxSchemaMigrator::ensureOutboxSchema($this->pdo);
    }

    public function recoverAndReconcile(?string $runId = null): ReconciliationReport
    {
        $nowEpoch = time();
        $nowUtc = gmdate('Y-m-d\TH:i:s\Z', $nowEpoch);
        [$reclaimed, $promoted, $requeued, $hardLocked, $findings] = [0, 0, 0, 0, []];

        $sql = "SELECT * FROM uaos_audit_outbox WHERE status = 'DISPATCHING' AND lease_expires_at_utc IS NOT NULL AND lease_expires_at_utc <= :now";
        $params = [':now' => $nowEpoch];
        if ($runId !== null) {
            $sql .= ' AND run_id = :r';
            $params[':r'] = $runId;
        }
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);

        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
            $reclaimed++;
            $id = (string)$row['outbox_id'];
            $rId = (string)$row['run_id'];
            $idem = $row['idempotency_key'] !== null ? (string)$row['idempotency_key'] : null;
            $event = $idem !== null ? $this->chainVerifier->findEventByIdempotencyKey($rId, $idem) : null;

            $anchorValid = $event !== null;
            $anchorHash = null;
            if ($event !== null && $this->trustAnchor !== null) {
                $report = $this->trustAnchor->verifyAnchoredHistory($rId);
                $anchorValid = $report->valid;
                $anchorHash = $report->anchoredHeadHash;
            }

            if ($event !== null && $anchorValid) {
                $this->pdo->prepare("UPDATE uaos_audit_outbox SET status = 'CONFIRMED', lease_expires_at_utc = NULL, next_retry_at_utc = NULL, confirmed_audit_seq = :seq, confirmed_entry_hash = :eh, confirmed_anchor_receipt_hash = :ah, confirmed_at_utc = :at, updated_at_utc = :at WHERE outbox_id = :id AND status = 'DISPATCHING'")
                    ->execute([':seq' => $event->seq, ':eh' => $event->entryHash, ':ah' => $anchorHash, ':at' => $nowUtc, ':id' => $id]);
                $this->pdo->prepare("UPDATE uaos_task_runs SET audit_confirmation_state = 'CONFIRMED', updated_at_utc = :at WHERE run_id = :r")
                    ->execute([':at' => $nowUtc, ':r' => $rId]);
                $promoted++;
                $findings[] = "Promoted expired outbox '{$id}' cleanly from verified .jsonl seq {$event->seq}.";
            } else {
                $this->pdo->prepare("UPDATE uaos_audit_outbox SET status = 'PENDING', lease_expires_at_utc = NULL, updated_at_utc = :at WHERE outbox_id = :id AND status = 'DISPATCHING'")
                    ->execute([':at' => $nowUtc, ':id' => $id]);
                $requeued++;
                $findings[] = "Reclaimed expired lease on unconfirmed outbox '{$id}' back to PENDING.";
            }
        }

        $orphanSql = "SELECT t.run_id FROM uaos_task_runs t LEFT JOIN uaos_audit_outbox o ON o.run_id = t.run_id "
            . "WHERE t.status IN ('SUCCESS', 'COMPLETED', 'FAILED', 'CANCELLED', 'FAILED_TIMEOUT') AND o.outbox_id IS NULL";
        $orphanParams = [];
        if ($runId !== null) {
            $orphanSql .= ' AND t.run_id = :r';
            $orphanParams[':r'] = $runId;
        }
        $oStmt = $this->pdo->prepare($orphanSql);
        $oStmt->execute($orphanParams);
        foreach ($oStmt->fetchAll(PDO::FETCH_COLUMN) as $orphanRun) {
            $hardLocked++;
            $findings[] = "ORPHAN_RESULT_HARD_LOCK: Run '{$orphanRun}' reached terminal status without transactional outbox row.";
        }

        if ($hardLocked > 0) {
            $this->pdo->prepare("INSERT OR REPLACE INTO uaos_system_flags (flag_key, flag_value, updated_at_utc) VALUES ('HARD_LOCK', :v, :at)")
                ->execute([':v' => implode('; ', $findings), ':at' => $nowUtc]);
            throw new PersistenceCorruptionException('HARD_LOCK: Reconciliation detected un-audited orphan terminal run: ' . implode('; ', $findings));
        }

        return new ReconciliationReport($reclaimed, $promoted, $requeued, $hardLocked, $findings);
    }
}
