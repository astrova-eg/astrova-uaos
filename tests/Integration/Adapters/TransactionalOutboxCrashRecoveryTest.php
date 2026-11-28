<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Adapters;

use RuntimeException;
use UniversalAgentOS\Adapters\Persistence\OutboxResultRecorder;
use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Audit\Outbox\AuditOutboxDispatcher;
use UniversalAgentOS\Audit\Outbox\ResultAuditReconciler;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\ResultRecordingStatus;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Runtime\ExecutionResult;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies transactional outbox pre-commit rollback, CAS lease contention, stale lease fencing,
 * crash recovery promotion without duplicate .jsonl writes, and orphan HARD_LOCK detection (REM-H-02).
 */
final class TransactionalOutboxCrashRecoveryTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_h02_crash_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        $pdo = null;

        try {
            $resolver = new PathResolver(projectRootDir: $tmp);
            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $audit = new JsonlAuditLogWriter($resolver);
            $chain = new AuditChainVerifier($resolver);
            $disp = new AuditOutboxDispatcher($pdo, $audit, $chain);

            // 1. Crash BEFORE SQLite COMMIT rolls back BOTH uaos_task_runs & uaos_audit_outbox
            $crashRec = new OutboxResultRecorder($pdo, $disp, $audit, beforeCommitHook: static function (): void {
                throw new RuntimeException('Simulated power loss pre-commit');
            });
            $rCrash = $crashRec->record(new ExecutionResult('T-CRASH', 'SUCCESS', 0, 'done', [], ['run_id' => 'RUN-CRASH']));
            Assert::assertEquals(ResultRecordingStatus::PERSISTENCE_FAILED, $rCrash->status, 'Pre-commit crash returns PERSISTENCE_FAILED');
            Assert::assertFalse($rCrash->isResultDurable(), 'Rolled-back result is not durable');
            Assert::assertEquals(0, (int)$pdo->query("SELECT COUNT(*) FROM uaos_audit_outbox WHERE run_id='RUN-CRASH'")->fetchColumn(), '0 outbox rows inserted');
            Assert::assertEquals(0, (int)$pdo->query("SELECT COUNT(*) FROM uaos_task_runs WHERE run_id='RUN-CRASH'")->fetchColumn(), '0 run rows inserted');

            // 2. Concurrent CAS lease contention & stale paused-worker attempt fencing
            $rec = new OutboxResultRecorder($pdo, $disp, $audit);
            $pend = $rec->record(new ExecutionResult('T-CAS', 'SUCCESS', 0, 'ok', [], ['run_id' => 'RUN-CAS']), deferDispatch: true);
            Assert::assertEquals(ResultRecordingStatus::PERSISTED_AUDIT_PENDING, $pend->status, 'Deferred queue returns PERSISTED_AUDIT_PENDING');
            Assert::assertFalse($pend->isFullyAudited(), 'Pending is NOT fully audited');

            // Lock lease manually via SQL to simulate Worker A paused holding DISPATCHING past lease
            $expiredEpoch = time() - 15;
            $pdo->prepare("UPDATE uaos_audit_outbox SET status = 'DISPATCHING', attempts = 1, lease_expires_at_utc = :fut WHERE outbox_id = :id")
                ->execute([':fut' => time() + 60, ':id' => $pend->outboxEventId]);
            $loser = $disp->dispatchEvent($pend->outboxEventId);
            Assert::assertEquals('LEASE_HELD_OR_NOT_ELIGIBLE', $loser->errorCode, 'Worker 2 refuses to steal active unexpired lease');

            // Expire lease & verify Worker B reclaims (attempts = 2), clears lease, and confirms
            $pdo->prepare('UPDATE uaos_audit_outbox SET lease_expires_at_utc = :exp WHERE outbox_id = :id')->execute([':exp' => $expiredEpoch, ':id' => $pend->outboxEventId]);
            $reclaim = $disp->dispatchEvent($pend->outboxEventId);
            Assert::assertTrue($reclaim->delivered, 'Worker B reclaims expired lease cleanly');
            Assert::assertEquals(2, $reclaim->attemptCount, 'Attempt count incremented to 2');
            Assert::assertEquals(null, $pdo->query("SELECT lease_expires_at_utc FROM uaos_audit_outbox WHERE outbox_id='{$pend->outboxEventId}'")->fetchColumn(), 'CONFIRMED clears lease_expires_at_utc to NULL');

            // 3. Crash AFTER .jsonl append BEFORE SQLite CONFIRMED commit: Reconciler promotes idempotently without duplicating .jsonl
            $rMid = $rec->record(new ExecutionResult('T-MID', 'SUCCESS', 0, 'mid', [], ['run_id' => 'RUN-MID']), deferDispatch: true);
            $audit->appendEvent('RUN-MID', 'EXECUTION_RESULT_RECORDED', ['task_id' => 'T-MID'], $rMid->idempotencyKey);
            $pdo->prepare("UPDATE uaos_audit_outbox SET status = 'DISPATCHING', attempts = 1, lease_expires_at_utc = :exp WHERE outbox_id = :id")
                ->execute([':exp' => $expiredEpoch, ':id' => $rMid->outboxEventId]);

            $anchor = new class implements AuditTrustAnchorInterface {
                public function anchorCheckpoint(AuditAnchorSubmission $s, bool $ss = true): AuditCheckpointReceipt {
                    return new AuditCheckpointReceipt(AuditCheckpointReceipt::VERSION, $s->runId, $s->seq, $s->chainHeadHash, $s->requestId, 'n', 'k', time(), 'sig');
                }
                public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport {
                    return new AnchorConsistencyReport(true, $runId, 1, hash('sha256', 'h'), 1, hash('sha256', 'h'));
                }
            };
            $reconciler = new ResultAuditReconciler($pdo, $chain, $anchor);
            $rep = $reconciler->recoverAndReconcile('RUN-MID');
            Assert::assertEquals(1, $rep->promotedConfirmed, 'Crash-recovery promoted expired DISPATCHING row from existing .jsonl entry');
            Assert::assertCount(1, file($tmp . '/.agent-os/audit/runs/RUN-MID.jsonl') ?: [], 'Exactly 1 .jsonl event written (zero duplicates)');

            // 4. Orphan terminal task run missing outbox row triggers HARD_LOCK
            $nowUtc = gmdate('Y-m-d\TH:i:s\Z');
            $pdo->prepare("INSERT INTO uaos_task_runs (run_id, task_id, agent_id, status, stage, audit_confirmation_state, started_at_utc, updated_at_utc) VALUES ('RUN-ORPHAN', 'T-ORPHAN', 'LCOR-001', 'SUCCESS', 10, 'CONFIRMED', :t, :t)")
                ->execute([':t' => $nowUtc]);
            Assert::assertThrows(PersistenceCorruptionException::class, static fn () => $reconciler->recoverAndReconcile(), 'Orphan terminal run without outbox row triggers HARD_LOCK');
        } finally {
            $pdo = null;
            gc_collect_cycles();
            self::rmDir($tmp);
        }
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) { return; }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
        @rmdir($dir);
    }
}
