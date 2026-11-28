<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use PDO;
use PDOException;
use UniversalAgentOS\Contracts\NonceStoreInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Exceptions\NonceReplayException;
use UniversalAgentOS\Exceptions\NonceStoreUnavailableException;
use UniversalAgentOS\Persistence\SqliteWalConnectionFactory;
use UniversalAgentOS\Security\Win32\Win32FsGuard;

/**
 * Authoritative SQLite WAL nonce ledger backed by .agent-os/state/uaos.sqlite (zero JSON downgrade).
 */
class PersistentNonceStore implements NonceStoreInterface
{
    private PDO $pdo;
    private SqliteWalConnectionFactory $connectionFactory;

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        ?Win32FsGuardInterface $fsGuard = null,
        ?SqliteWalConnectionFactory $connectionFactory = null,
        ?callable $legacyCrashHook = null
    ) {
        $this->connectionFactory = $connectionFactory ?? new SqliteWalConnectionFactory($pathResolver);
        $this->pdo = $this->connectionFactory->openV1Connection();
        $guard = $fsGuard ?? new Win32FsGuard();
        $this->runLegacyMigrationUnderLock($guard, $legacyCrashHook);
    }

    public function consumeNonce(string $nonce, string $taskId, int $expiresAt): bool
    {
        $this->armPendingCommit($nonce, $taskId, '', '', '', 'GATE4_CONSUME', $expiresAt);
        $this->finalizeCommit($nonce, 'COMMITTED');
        return true;
    }

    public function armPendingCommit(
        string $nonce, string $taskId, string $runId, string $intentId, string $keyId, string $operation, int $expiresAt
    ): void {
        $now = time();
        if ($now > $expiresAt) { throw new NonceReplayException("Nonce '{$nonce}' has expired at timestamp {$expiresAt}."); }
        $txStarted = false;
        try {
            $this->pdo->exec('BEGIN IMMEDIATE;');
            $txStarted = true;
            $stmt = $this->pdo->prepare('INSERT INTO consumed_nonces (nonce, task_id, run_id, intent_id, key_id, operation, commit_status, consumed_at, expires_at) VALUES (:nonce, :task_id, :run_id, :intent_id, :key_id, :op, "ARMED_PENDING_COMMIT", :now, :expires_at)');
            $stmt->execute([':nonce' => $nonce, ':task_id' => $taskId, ':run_id' => $runId, ':intent_id' => $intentId, ':key_id' => $keyId, ':op' => $operation, ':now' => $now, ':expires_at' => $expiresAt]);
            $this->pdo->exec('COMMIT;');
        } catch (PDOException $e) {
            if ($txStarted || $this->pdo->inTransaction()) {
                try { $this->pdo->exec('ROLLBACK;'); } catch (PDOException) {}
            }
            if (str_contains($e->getMessage(), 'UNIQUE constraint failed') || str_contains($e->getMessage(), '19')) {
                throw new NonceReplayException("Replay attack detected: Nonce '{$nonce}' has already been consumed.");
            }
            throw new NonceStoreUnavailableException('Atomic nonce arming failed: ' . $e->getMessage(), 'NONCE_STORE_UNAVAILABLE', 0, $e);
        }
    }

    public function finalizeCommit(string $nonce, string $commitStatus = 'COMMITTED'): void
    {
        $stmt = $this->pdo->prepare('UPDATE consumed_nonces SET commit_status = :status WHERE nonce = :nonce');
        $stmt->execute([':status' => $commitStatus, ':nonce' => $nonce]);
    }

    public function isConsumed(string $nonce): bool
    {
        $stmt = $this->pdo->prepare('SELECT 1 FROM consumed_nonces WHERE nonce = :nonce');
        $stmt->execute([':nonce' => $nonce]);
        return $stmt->fetchColumn() !== false;
    }

    public function getNonceRecord(string $nonce): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM consumed_nonces WHERE nonce = :nonce');
        $stmt->execute([':nonce' => $nonce]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $row : null;
    }

    public function getSchemaMeta(string $key): ?string
    {
        $stmt = $this->pdo->prepare('SELECT value FROM uaos_schema_meta WHERE key = :k');
        $stmt->execute([':k' => $key]);
        $val = $stmt->fetchColumn();
        return is_string($val) ? $val : null;
    }

    public function pruneExpired(int $now): int
    {
        $stmt = $this->pdo->prepare('DELETE FROM consumed_nonces WHERE expires_at < :now AND commit_status = "COMMITTED"');
        $stmt->execute([':now' => $now]);
        return $stmt->rowCount();
    }

    public function getDiagnostics(): array
    {
        return [
            'backend' => 'sqlite_wal',
            'sqlite_path' => $this->connectionFactory->getDatabasePath(),
            'legacy_data_migration_state' => $this->getSchemaMeta('legacy_data_migration_state'),
            'legacy_archival_state' => $this->getSchemaMeta('legacy_archival_state'),
            'schema_version' => $this->getSchemaMeta('schema_version'),
        ];
    }

    public function getConnection(): PDO
    {
        return $this->pdo;
    }

    private function runLegacyMigrationUnderLock(Win32FsGuardInterface $guard, ?callable $crashHook): void
    {
        $legacyPath = $this->pathResolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'nonces.sqlite';
        $dataState = $this->getSchemaMeta('legacy_data_migration_state');
        $archState = $this->getSchemaMeta('legacy_archival_state');
        if ($dataState === 'DATA_COMMITTED' && $archState === 'ARCHIVED_VERIFIED' && !is_file($legacyPath)) {
            return;
        }
        if ($dataState === 'NOT_NEEDED' && !is_file($legacyPath)) {
            return;
        }

        $locksDir = $this->pathResolver->getProjectLocksDir();
        if (!is_dir($locksDir)) {
            mkdir($locksDir, 0755, true);
        }
        $lockHandle = fopen($locksDir . DIRECTORY_SEPARATOR . 'legacy-nonces-migration.lock', 'c+');
        if ($lockHandle === false || !flock($lockHandle, LOCK_EX)) {
            throw new NonceStoreUnavailableException('Failed acquiring legacy-nonces-migration.lock.');
        }
        try {
            (new LegacyNonceMigrationOrchestrator($this->pathResolver))->runPhaseAIfNeeded($this->pdo, $legacyPath, $crashHook);
            (new LegacyNonceArchivalManager($this->pathResolver, $guard))->runPhaseBIfNeeded($this->pdo, $legacyPath, $crashHook);
        } finally {
            flock($lockHandle, LOCK_UN);
            fclose($lockHandle);
        }
    }
}
