<?php

declare(strict_types=1);

namespace UniversalAgentOS\Adapters\Persistence;

use Closure;
use PDO;
use Throwable;
use UniversalAgentOS\Audit\AuditSecretRedactor;
use UniversalAgentOS\Contracts\Audit\AuditOutboxDispatcherInterface;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\DTO\ResultRecordingReceipt;
use UniversalAgentOS\DTO\ResultRecordingStatus;
use UniversalAgentOS\Persistence\OutboxSchemaMigrator;
use UniversalAgentOS\Runtime\ExecutionResult;

/**
 * Atomic single-SQLite-tx result + outbox recorder with idempotency conflict HARD_LOCK detection (REM-H-02).
 */
final class OutboxResultRecorder
{
    public function __construct(
        private readonly PDO $pdo,
        private readonly AuditOutboxDispatcherInterface $dispatcher,
        private readonly ?AuditLogWriterInterface $auditWriter = null,
        private readonly AuditSecretRedactor $redactor = new AuditSecretRedactor(),
        private readonly ?Closure $beforeCommitHook = null
    ) {
        OutboxSchemaMigrator::ensureOutboxSchema($this->pdo);
    }

    public function record(ExecutionResult $result, bool $deferDispatch = false): ResultRecordingReceipt
    {
        $runId = trim((string)($result->telemetry['run_id'] ?? ('RUN-' . $result->taskId)));
        $taskId = trim($result->taskId);
        $attemptSeq = (int)($result->telemetry['attempt_seq'] ?? 1);
        $agentId = trim((string)($result->telemetry['agent_id'] ?? 'ORCH-001'));
        $stage = (int)($result->telemetry['stage'] ?? 10);
        $nowUtc = gmdate('Y-m-d\TH:i:s\Z');

        $redactedOutput = $this->redactor->sanitizeString($result->output);
        $redactedTelemetry = $this->redactor->sanitizeForAudit($result->telemetry);
        $payload = ['task_id' => $taskId, 'status' => $result->status, 'exit_code' => $result->exitCode, 'output' => $redactedOutput, 'telemetry' => $redactedTelemetry];
        $payloadJson = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        $digest = hash('sha256', $payloadJson);
        $idempotencyKey = hash('sha256', json_encode(['run_id' => $runId, 'task_id' => $taskId, 'attempt_seq' => $attemptSeq, 'event_type' => 'EXECUTION_RESULT_RECORDED'], JSON_THROW_ON_ERROR));

        if ($taskId === '' || trim($result->status) === '') {
            return new ResultRecordingReceipt(ResultRecordingStatus::PERSISTENCE_FAILED, $runId, $taskId, null, $idempotencyKey, $digest, recordedAtUtc: $nowUtc, failureReasonCode: 'INVALID_RESULT_PAYLOAD');
        }

        $outboxId = null;
        $txActive = false;
        try {
            $this->pdo->exec('BEGIN IMMEDIATE;');
            $txActive = true;
            $find = $this->pdo->prepare('SELECT * FROM uaos_audit_outbox WHERE idempotency_key = :k LIMIT 1');
            $find->execute([':k' => $idempotencyKey]);
            $existing = $find->fetch(PDO::FETCH_ASSOC);

            if (is_array($existing)) {
                $same = hash_equals((string)$existing['result_digest_sha256'], $digest)
                    && (string)$existing['task_id'] === $taskId
                    && (string)$existing['run_id'] === $runId;
                if (!$same) {
                    $this->pdo->prepare("UPDATE uaos_audit_outbox SET status = 'DEAD_LETTER_HARD_LOCK', lease_expires_at_utc = NULL, last_error = 'IDEMPOTENCY_CONFLICT_DIGEST_MISMATCH', updated_at_utc = :at WHERE outbox_id = :id")
                        ->execute([':at' => $nowUtc, ':id' => (string)$existing['outbox_id']]);
                    $this->pdo->prepare("INSERT OR REPLACE INTO uaos_system_flags (flag_key, flag_value, updated_at_utc) VALUES ('HARD_LOCK', :v, :at)")
                        ->execute([':v' => "IDEMPOTENCY_CONFLICT_DIGEST_MISMATCH:{$idempotencyKey}", ':at' => $nowUtc]);
                    $this->pdo->exec('COMMIT;');
                    $txActive = false;
                    $this->auditWriter?->appendEvent($runId, 'IDEMPOTENCY_CONFLICT_DIGEST_MISMATCH', ['outbox_id' => $existing['outbox_id'], 'task_id' => $taskId]);
                    return new ResultRecordingReceipt(ResultRecordingStatus::PERSISTENCE_FAILED, $runId, $taskId, (string)$existing['outbox_id'], $idempotencyKey, $digest, attemptCount: (int)$existing['attempts'], recordedAtUtc: $nowUtc, failureReasonCode: 'IDEMPOTENCY_CONFLICT_DIGEST_MISMATCH');
                }
                $outboxId = (string)$existing['outbox_id'];
                if ($existing['status'] === 'CONFIRMED') {
                    $this->pdo->exec('COMMIT;');
                    return new ResultRecordingReceipt(ResultRecordingStatus::PERSISTED_AUDIT_CONFIRMED, $runId, $taskId, $outboxId, $idempotencyKey, $digest, (int)$existing['confirmed_audit_seq'], (string)$existing['confirmed_entry_hash'], $existing['confirmed_anchor_receipt_hash'] !== null ? (string)$existing['confirmed_anchor_receipt_hash'] : null, (int)$existing['attempts'], (string)$existing['confirmed_at_utc']);
                }
                if ($existing['status'] === 'DEAD_LETTER_HARD_LOCK') {
                    $this->pdo->exec('COMMIT;');
                    return new ResultRecordingReceipt(ResultRecordingStatus::PERSISTENCE_FAILED, $runId, $taskId, $outboxId, $idempotencyKey, $digest, attemptCount: (int)$existing['attempts'], recordedAtUtc: $nowUtc, failureReasonCode: 'DEAD_LETTER_HARD_LOCK');
                }
                $this->pdo->exec('COMMIT;');
            } else {
                $outboxId = sprintf('OUT-%s-%s', gmdate('YmdHis'), bin2hex(random_bytes(6)));
                $this->pdo->prepare("INSERT INTO uaos_task_runs (run_id, task_id, agent_id, status, stage, audit_confirmation_state, started_at_utc, updated_at_utc, summary) VALUES (:r, :t, :a, :st, :sg, 'PENDING', :at, :at, :sum) ON CONFLICT(run_id) DO UPDATE SET status = CASE WHEN uaos_task_runs.status IN ('VERIFYING', 'EXECUTING', 'PLANNING') THEN uaos_task_runs.status ELSE excluded.status END, stage=excluded.stage, audit_confirmation_state='PENDING', updated_at_utc=excluded.updated_at_utc, summary=excluded.summary")
                    ->execute([':r' => $runId, ':t' => $taskId, ':a' => $agentId, ':st' => $result->status, ':sg' => $stage, ':at' => $nowUtc, ':sum' => mb_substr($redactedOutput, 0, 240)]);
                $this->pdo->prepare("INSERT INTO uaos_audit_outbox (outbox_id, run_id, task_id, event_type, payload_json, status, attempts, lease_expires_at_utc, idempotency_key, result_digest_sha256, next_retry_at_utc, created_at_utc, updated_at_utc) VALUES (:id, :r, :t, 'EXECUTION_RESULT_RECORDED', :pj, 'PENDING', 0, NULL, :k, :d, NULL, :at, :at)")
                    ->execute([':id' => $outboxId, ':r' => $runId, ':t' => $taskId, ':pj' => $payloadJson, ':k' => $idempotencyKey, ':d' => $digest, ':at' => $nowUtc]);
                if ($this->beforeCommitHook !== null) { ($this->beforeCommitHook)($this->pdo, $outboxId); }
                $this->pdo->exec('COMMIT;');
            }
        } catch (Throwable) {
            if ($txActive) { try { $this->pdo->exec('ROLLBACK;'); } catch (Throwable) {} }
            return new ResultRecordingReceipt(ResultRecordingStatus::PERSISTENCE_FAILED, $runId, $taskId, null, $idempotencyKey, $digest, recordedAtUtc: $nowUtc, failureReasonCode: 'SQLITE_TX_FAILED');
        }

        if ($deferDispatch) {
            return new ResultRecordingReceipt(ResultRecordingStatus::PERSISTED_AUDIT_PENDING, $runId, $taskId, $outboxId, $idempotencyKey, $digest, recordedAtUtc: $nowUtc);
        }
        $delivery = $this->dispatcher->dispatchEvent($outboxId);
        $mapped = match ($delivery->outboxStatus) {
            'CONFIRMED' => ResultRecordingStatus::PERSISTED_AUDIT_CONFIRMED,
            'FAILED_RETRYABLE' => ResultRecordingStatus::AUDIT_DELIVERY_FAILED_RETRYABLE,
            'DEAD_LETTER_HARD_LOCK' => ResultRecordingStatus::PERSISTENCE_FAILED,
            default => ResultRecordingStatus::PERSISTED_AUDIT_PENDING,
        };
        return new ResultRecordingReceipt($mapped, $runId, $taskId, $outboxId, $idempotencyKey, $digest, $delivery->auditSeq, $delivery->auditEntryHash, $delivery->anchorReceiptHash, $delivery->attemptCount, $nowUtc, $delivery->errorCode);
    }
}
