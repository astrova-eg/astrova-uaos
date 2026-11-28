<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Gateway;

use PDO;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;
use UniversalAgentOS\Persistence\SqliteWalConnectionFactory;

/**
 * Reconciles interrupted ARMED_PENDING_COMMIT TOCTOU mutations safely across crashes (REM-E-04).
 */
final class ToctouCrashReconciler
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly Win32FsGuardInterface $fsGuard,
        private readonly AuditLogWriterInterface $auditWriter
    ) {
    }

    /** @return array<int, array<string, string>> */
    public function reconcilePendingCommits(?PDO $pdo = null): array
    {
        $db = $pdo ?? (new SqliteWalConnectionFactory($this->pathResolver))->openV1Connection();
        $rows = $db->query("SELECT nonce, task_id, run_id, intent_id FROM consumed_nonces WHERE commit_status = 'ARMED_PENDING_COMMIT'")->fetchAll(PDO::FETCH_ASSOC);
        $outcomes = [];
        foreach ($rows as $row) {
            $nonce = (string)$row['nonce'];
            $runId = (string)($row['run_id'] ?: $row['task_id'] ?: 'TOCTOU-RECOVERY');
            $armFile = $this->pathResolver->getProjectAuditRecoveryDir() . DIRECTORY_SEPARATOR . "arm_{$nonce}.json";
            if (!is_file($armFile)) {
                $db->prepare("UPDATE consumed_nonces SET commit_status = 'UNKNOWN_TARGET_STATE' WHERE nonce = :n")->execute([':n' => $nonce]);
                throw new PersistenceCorruptionException("HARD_LOCK: UNKNOWN_TARGET_STATE missing arm manifest for nonce '{$nonce}'.", 'HARD_LOCK');
            }
            $meta = json_decode((string)file_get_contents($armFile), true);
            $target = (string)($meta['target_path'] ?? '');
            $expectedBase = (string)($meta['expected_base_hash'] ?? '');
            $payloadHash = (string)($meta['payload_sha256'] ?? '');
            $mode = (string)($meta['mode'] ?? 'WRITE');

            $actualHash = $this->inspectTargetHash($target);
            if ($mode === 'DELETE') {
                $status = ($actualHash === 'ABSENT') ? 'MUTATION_COMMITTED_UNFINALIZED_AUDIT'
                    : ($actualHash === $expectedBase ? 'MUTATION_ROLLED_BACK_NO_REPLAY' : 'UNKNOWN_TARGET_STATE');
            } elseif (($expectedBase === 'NEW_FILE' && $actualHash === 'ABSENT') || ($expectedBase !== 'NEW_FILE' && hash_equals($expectedBase, $actualHash))) {
                $status = 'MUTATION_ROLLED_BACK_NO_REPLAY';
            } elseif ($payloadHash !== '' && hash_equals($payloadHash, $actualHash)) {
                try {
                    $this->auditWriter->appendEvent($runId, 'MUTATION_COMMITTED_RECOVERED', ['nonce' => $nonce, 'target' => basename($target)]);
                    $status = 'MUTATION_COMMITTED_UNFINALIZED_AUDIT';
                } catch (\Throwable) {
                    $status = 'MUTATION_COMMITTED_AUDIT_FAILURE';
                }
            } else {
                $db->prepare("UPDATE consumed_nonces SET commit_status = 'UNKNOWN_TARGET_STATE' WHERE nonce = :n")->execute([':n' => $nonce]);
                throw new PersistenceCorruptionException("HARD_LOCK: UNKNOWN_TARGET_STATE hash ambiguity on '{$target}' (nonce={$nonce}).", 'HARD_LOCK');
            }
            $db->prepare('UPDATE consumed_nonces SET commit_status = :s WHERE nonce = :n')->execute([':s' => $status, ':n' => $nonce]);
            $this->auditWriter->appendEvent($runId, 'TOCTOU_CRASH_RECONCILED', ['nonce' => $nonce, 'status' => $status]);
            $outcomes[] = ['nonce' => $nonce, 'status' => $status];
        }
        return $outcomes;
    }

    private function inspectTargetHash(string $target): string
    {
        if (PHP_OS_FAMILY === 'Windows') {
            $id = $this->fsGuard->inspectTarget($target);
            return $id->exists ? (string)($id->sha256 ?? '') : 'ABSENT';
        }
        return is_file($target) ? (string)hash_file('sha256', $target) : 'ABSENT';
    }
}
