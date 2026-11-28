<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit\Outbox;

use PDO;
use Throwable;
use UniversalAgentOS\Audit\AuditSecretRedactor;
use UniversalAgentOS\Contracts\Audit\AuditOutboxDispatcherInterface;
use UniversalAgentOS\Contracts\AuditChainVerifierInterface;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\OutboxBatchReport;
use UniversalAgentOS\DTO\OutboxDeliveryResult;
use UniversalAgentOS\Persistence\OutboxSchemaMigrator;

/**
 * Atomic CAS lease-claiming outbox dispatcher delivering audit & anchor records idempotently (REM-H-02).
 */
final class AuditOutboxDispatcher implements AuditOutboxDispatcherInterface
{
    public function __construct(
        private readonly PDO $pdo,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly AuditChainVerifierInterface $chainVerifier,
        private readonly ?AuditTrustAnchorInterface $trustAnchor = null,
        private readonly int $leaseSeconds = 30,
        private readonly int $maxAttempts = 5,
        private readonly bool $requireAnchor = false,
        private readonly AuditSecretRedactor $redactor = new AuditSecretRedactor()
    ) {
        OutboxSchemaMigrator::ensureOutboxSchema($this->pdo);
    }

    public function dispatchEvent(string $outboxEventId): OutboxDeliveryResult
    {
        $nowEpoch = time();
        $txActive = false;
        try {
            $this->pdo->exec('BEGIN IMMEDIATE;');
            $txActive = true;
            $rowStmt = $this->pdo->prepare('SELECT * FROM uaos_audit_outbox WHERE outbox_id = :id');
            $rowStmt->execute([':id' => $outboxEventId]);
            $row = $rowStmt->fetch(PDO::FETCH_ASSOC);
            if (!is_array($row)) { $this->pdo->exec('ROLLBACK;'); return new OutboxDeliveryResult($outboxEventId, false, 'NOT_FOUND', errorCode: 'OUTBOX_NOT_FOUND'); }
            if ($row['status'] === 'CONFIRMED') {
                $this->pdo->exec('COMMIT;');
                return new OutboxDeliveryResult($outboxEventId, true, 'CONFIRMED', (int)$row['confirmed_audit_seq'], (string)$row['confirmed_entry_hash'], $row['confirmed_anchor_receipt_hash'] !== null ? (string)$row['confirmed_anchor_receipt_hash'] : null, null, (int)$row['attempts']);
            }
            if ($row['status'] === 'DEAD_LETTER_HARD_LOCK') { $this->pdo->exec('COMMIT;'); return new OutboxDeliveryResult($outboxEventId, false, 'DEAD_LETTER_HARD_LOCK', errorCode: 'HARD_LOCK', attemptCount: (int)$row['attempts']); }
            $claimStmt = $this->pdo->prepare("UPDATE uaos_audit_outbox SET status = 'DISPATCHING', attempts = attempts + 1, lease_expires_at_utc = :lease, updated_at_utc = :nowUtc WHERE outbox_id = :id AND (status = 'PENDING' OR (status = 'FAILED_RETRYABLE' AND (next_retry_at_utc IS NULL OR next_retry_at_utc <= :now)) OR (status = 'DISPATCHING' AND lease_expires_at_utc IS NOT NULL AND lease_expires_at_utc <= :now))");
            $claimStmt->execute([':lease' => $nowEpoch + max(5, $this->leaseSeconds), ':nowUtc' => gmdate('Y-m-d\TH:i:s\Z', $nowEpoch), ':id' => $outboxEventId, ':now' => $nowEpoch]);
            if ($claimStmt->rowCount() !== 1) { $this->pdo->exec('COMMIT;'); return new OutboxDeliveryResult($outboxEventId, false, (string)$row['status'], errorCode: 'LEASE_HELD_OR_NOT_ELIGIBLE', attemptCount: (int)$row['attempts']); }
            $claimedAttempt = (int)$row['attempts'] + 1;
            $this->pdo->exec('COMMIT;');
        } catch (Throwable) {
            if ($txActive) { try { $this->pdo->exec('ROLLBACK;'); } catch (Throwable) {} }
            return new OutboxDeliveryResult($outboxEventId, false, 'FAILED_RETRYABLE', errorCode: 'CLAIM_TX_ERROR');
        }

        return $this->deliverAndFinalize($row, $claimedAttempt);
    }

    public function dispatchPendingBatch(int $limit = 50): OutboxBatchReport
    {
        $stmt = $this->pdo->prepare("SELECT outbox_id FROM uaos_audit_outbox WHERE status = 'PENDING' OR (status = 'FAILED_RETRYABLE' AND (next_retry_at_utc IS NULL OR next_retry_at_utc <= :now)) OR (status = 'DISPATCHING' AND lease_expires_at_utc IS NOT NULL AND lease_expires_at_utc <= :now) ORDER BY created_at_utc ASC LIMIT :lim");
        $stmt->bindValue(':now', time(), PDO::PARAM_INT);
        $stmt->bindValue(':lim', max(1, $limit), PDO::PARAM_INT);
        $stmt->execute();

        $results = [];
        [$claimed, $confirmed, $retryable, $locked] = [0, 0, 0, 0];
        foreach ($stmt->fetchAll(PDO::FETCH_COLUMN) as $id) {
            $res = $this->dispatchEvent((string)$id);
            $results[] = $res;
            if ($res->errorCode !== 'LEASE_HELD_OR_NOT_ELIGIBLE') { $claimed++; }
            match ($res->outboxStatus) { 'CONFIRMED' => $confirmed++, 'DEAD_LETTER_HARD_LOCK' => $locked++, 'FAILED_RETRYABLE' => $retryable++, default => null };
        }
        return new OutboxBatchReport($claimed, $confirmed, $retryable, $locked, $results);
    }

    /** @param array<string, mixed> $row */
    private function deliverAndFinalize(array $row, int $attempt): OutboxDeliveryResult
    {
        [$id, $runId] = [(string)$row['outbox_id'], (string)$row['run_id']];
        $idem = $row['idempotency_key'] !== null ? (string)$row['idempotency_key'] : null;
        $payload = json_decode((string)$row['payload_json'], true);
        try {
            $event = ($idem !== null ? $this->chainVerifier->findEventByIdempotencyKey($runId, $idem) : null)
                ?? $this->auditWriter->appendEvent($runId, (string)$row['event_type'], is_array($payload) ? $payload : [], $idem);
            $anchorHash = null;
            if ($this->trustAnchor !== null) {
                $r = $this->trustAnchor->anchorCheckpoint(new AuditAnchorSubmission($runId, $event->seq, $event->entryHash, max(0, $event->seq - 1), (string)($row['result_digest_sha256'] ?? hash('sha256', (string)$row['payload_json'])), $idem ?? $id), $this->requireAnchor);
                $anchorHash = $r->receiptDigestSha256 ?? hash('sha256', $r->signatureB64u);
            }
            $nowUtc = gmdate('Y-m-d\TH:i:s\Z');
            $ok = $this->commitCasUpdate("UPDATE uaos_audit_outbox SET status = 'CONFIRMED', lease_expires_at_utc = NULL, next_retry_at_utc = NULL, confirmed_audit_seq = :seq, confirmed_entry_hash = :eh, confirmed_anchor_receipt_hash = :ah, confirmed_at_utc = :at, updated_at_utc = :at, last_error = NULL WHERE outbox_id = :id AND status = 'DISPATCHING' AND attempts = :att", [':seq' => $event->seq, ':eh' => $event->entryHash, ':ah' => $anchorHash, ':at' => $nowUtc, ':id' => $id, ':att' => $attempt], $runId, $nowUtc);
            return $ok ? new OutboxDeliveryResult($id, true, 'CONFIRMED', $event->seq, $event->entryHash, $anchorHash, null, $attempt) : new OutboxDeliveryResult($id, false, 'DISPATCHING', errorCode: 'STALE_LEASE_OVERRIDDEN', attemptCount: $attempt);
        } catch (Throwable $e) {
            $dead = $attempt >= $this->maxAttempts;
            $nextStatus = $dead ? 'DEAD_LETTER_HARD_LOCK' : 'FAILED_RETRYABLE';
            $this->commitCasUpdate('UPDATE uaos_audit_outbox SET status = :st, lease_expires_at_utc = NULL, next_retry_at_utc = :nr, last_error = :err, updated_at_utc = :at WHERE outbox_id = :id AND status = :disp AND attempts = :att', [':st' => $nextStatus, ':nr' => $dead ? null : (time() + min(300, 1 << min(8, $attempt))), ':err' => mb_substr($this->redactor->sanitizeString($e->getMessage()), 0, 500), ':at' => gmdate('Y-m-d\TH:i:s\Z'), ':id' => $id, ':disp' => 'DISPATCHING', ':att' => $attempt]);
            return new OutboxDeliveryResult($id, false, $nextStatus, errorCode: $dead ? 'MAX_ATTEMPTS_HARD_LOCK' : 'AUDIT_DELIVERY_FAILED_RETRYABLE', attemptCount: $attempt);
        }
    }

    /** @param array<string, mixed> $params */
    private function commitCasUpdate(string $sql, array $params, ?string $confirmRunId = null, ?string $nowUtc = null): bool
    {
        $txActive = false;
        try {
            $this->pdo->exec('BEGIN IMMEDIATE;');
            $txActive = true;
            $st = $this->pdo->prepare($sql);
            $st->execute($params);
            if ($st->rowCount() !== 1) { $this->pdo->exec('ROLLBACK;'); return false; }
            if ($confirmRunId !== null && $nowUtc !== null) {
                $this->pdo->prepare("UPDATE uaos_task_runs SET audit_confirmation_state = 'CONFIRMED', updated_at_utc = :at WHERE run_id = :r")->execute([':at' => $nowUtc, ':r' => $confirmRunId]);
            }
            $this->pdo->exec('COMMIT;');
            return true;
        } catch (Throwable) {
            if ($txActive) { try { $this->pdo->exec('ROLLBACK;'); } catch (Throwable) {} }
            return false;
        }
    }
}
