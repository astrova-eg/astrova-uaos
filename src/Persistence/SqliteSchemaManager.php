<?php

declare(strict_types=1);

namespace UniversalAgentOS\Persistence;

use PDO;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;
use UniversalAgentOS\Security\Win32\Win32FsGuard;

/**
 * Upgrades uaos.sqlite cleanly from v1 to v2 with Online Backup and retires legacy research_cache.sqlite (REM-F-03).
 */
final class SqliteSchemaManager
{
    private const V2_TABLES = [
        'CREATE TABLE IF NOT EXISTS uaos_task_runs (run_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, agent_id TEXT NOT NULL, status TEXT NOT NULL, stage INTEGER NOT NULL, audit_confirmation_state TEXT NOT NULL DEFAULT "PENDING", parent_run_id TEXT, started_at_utc TEXT NOT NULL, updated_at_utc TEXT NOT NULL, completed_at_utc TEXT, summary TEXT, metadata_json TEXT NOT NULL DEFAULT "{}")',
        'CREATE TABLE IF NOT EXISTS uaos_gate_certificates (certificate_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, gate_index INTEGER NOT NULL, decision TEXT NOT NULL, cert_hash_sha256 TEXT NOT NULL, issued_at_utc TEXT NOT NULL, prereq_hashes_json TEXT NOT NULL DEFAULT "{}", authorizer_id TEXT, details_json TEXT NOT NULL DEFAULT "{}", failure_code TEXT, UNIQUE(run_id, gate_index, cert_hash_sha256))',
        'CREATE TABLE IF NOT EXISTS uaos_audit_checkpoints (checkpoint_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, seq INTEGER NOT NULL, chain_head_hash TEXT NOT NULL, anchor_receipt_json TEXT NOT NULL, remote_replicated INTEGER NOT NULL DEFAULT 0, created_at_utc TEXT NOT NULL)',
        'CREATE TABLE IF NOT EXISTS uaos_audit_outbox (outbox_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, task_id TEXT NOT NULL, event_type TEXT NOT NULL, payload_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT "PENDING", attempts INTEGER NOT NULL DEFAULT 0, lease_expires_at_utc INTEGER, last_error TEXT, created_at_utc TEXT NOT NULL, updated_at_utc TEXT NOT NULL)',
        'CREATE TABLE IF NOT EXISTS uaos_handoffs (handoff_id TEXT PRIMARY KEY, root_run_id TEXT NOT NULL, parent_run_id TEXT NOT NULL, child_run_id TEXT NOT NULL, source_agent_id TEXT NOT NULL, target_agent_id TEXT NOT NULL, capabilities_json TEXT NOT NULL, hop_depth INTEGER NOT NULL, issued_at_utc TEXT NOT NULL, status TEXT NOT NULL DEFAULT "ACTIVE")',
        'CREATE TABLE IF NOT EXISTS uaos_verification_runs (verification_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, category TEXT NOT NULL, status TEXT NOT NULL, passed_count INTEGER NOT NULL, failed_count INTEGER NOT NULL, skipped_count INTEGER NOT NULL, exit_code INTEGER NOT NULL, stdout_sha256 TEXT NOT NULL, redacted_snippet TEXT NOT NULL, duration_ms INTEGER NOT NULL, executed_at_utc TEXT NOT NULL, reason_code TEXT)',
        'CREATE TABLE IF NOT EXISTS uaos_llm_usage (usage_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, session_id TEXT NOT NULL, day_utc TEXT NOT NULL, driver TEXT NOT NULL, model_id TEXT NOT NULL, prompt_tokens INTEGER NOT NULL, completion_tokens INTEGER NOT NULL, cost_microusd INTEGER NOT NULL, recorded_at_utc TEXT NOT NULL)',
        'CREATE TABLE IF NOT EXISTS uaos_research_index (dossier_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, project_identity TEXT NOT NULL, research_depth TEXT NOT NULL, researched_at TEXT NOT NULL, expires_at TEXT, gate_0_status TEXT NOT NULL, dossier_hash TEXT NOT NULL, is_sealed INTEGER NOT NULL, file_path TEXT NOT NULL, indexed_at INTEGER NOT NULL)',
        'CREATE TABLE IF NOT EXISTS uaos_system_flags (flag_key TEXT PRIMARY KEY, flag_value TEXT NOT NULL, updated_at_utc TEXT NOT NULL)',
        'CREATE INDEX IF NOT EXISTS idx_uaos_research_task_id ON uaos_research_index(task_id)',
        'CREATE INDEX IF NOT EXISTS idx_uaos_research_at ON uaos_research_index(researched_at)',
        'CREATE INDEX IF NOT EXISTS idx_uaos_outbox_status ON uaos_audit_outbox(status, lease_expires_at_utc)',
    ];

    private SqliteWalConnectionFactory $factory;
    private SqliteBackupManager $backupManager;
    private Win32FsGuardInterface $fsGuard;

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        ?SqliteWalConnectionFactory $factory = null,
        ?Win32FsGuardInterface $fsGuard = null
    ) {
        $this->factory = $factory ?? new SqliteWalConnectionFactory($pathResolver);
        $this->backupManager = new SqliteBackupManager($pathResolver);
        $this->fsGuard = $fsGuard ?? new Win32FsGuard();
    }

    public function upgradeToV2(?callable $beforeCommitHook = null): PDO
    {
        $pdo = $this->factory->openV1Connection();
        $ver = $pdo->query("SELECT value FROM uaos_schema_meta WHERE key = 'schema_version'")->fetchColumn();
        $hasV2 = $pdo->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='uaos_research_index'")->fetchColumn() !== false;
        if ((string)$ver === '2' && $hasV2) {
            return $pdo;
        }

        $preBak = $this->factory->getDatabasePath() . '.pre-v2.bak';
        if (!file_exists($preBak)) {
            $this->backupManager->createOnlineBackup($pdo, $preBak);
        }

        $pdo->exec('BEGIN IMMEDIATE;');
        try {
            foreach (self::V2_TABLES as $ddl) {
                $pdo->exec($ddl);
            }
            if ($beforeCommitHook !== null) {
                $beforeCommitHook($pdo);
            }
            $pdo->exec("INSERT OR REPLACE INTO uaos_schema_meta (key, value) VALUES ('schema_version', '2')");
            OutboxSchemaMigrator::ensureOutboxSchema($pdo);
            $pdo->exec('COMMIT;');
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) {
                $pdo->exec('ROLLBACK;');
            }
            throw new PersistenceCorruptionException('Schema v2 upgrade failed and rolled back cleanly: ' . $e->getMessage(), 'HARD_LOCK', 0, $e);
        }
        return $pdo;
    }

    public function retireLegacyResearchCache(PDO $pdo, ?string $legacyCachePath = null): bool
    {
        $legacy = $legacyCachePath ?? ($this->pathResolver->getProjectStorageDir() . '/research/index/research_cache.sqlite');
        if (!is_file($legacy)) {
            return false;
        }
        $locksDir = $this->pathResolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'locks';
        if (!is_dir($locksDir)) {
            mkdir($locksDir, 0755, true);
        }
        $lockFp = fopen($locksDir . DIRECTORY_SEPARATOR . 'legacy-research-migration.lock', 'cb');
        if ($lockFp === false || !flock($lockFp, LOCK_EX)) {
            if ($lockFp !== false) {
                fclose($lockFp);
            }
            throw new PersistenceCorruptionException('Unable to lock legacy research_cache.sqlite retirement.');
        }

        try {
            if (!is_file($legacy)) {
                return false;
            }
            $legacyPdo = SqliteWalConnectionFactory::openRawWal($legacy, $this->pathResolver);
            $legacyPdo->exec('PRAGMA wal_checkpoint(TRUNCATE);');
            $qc = $legacyPdo->query('PRAGMA quick_check;')->fetchColumn();
            $legacyPdo = null;
            if ($qc !== 'ok') {
                throw new PersistenceCorruptionException("HARD_LOCK: Legacy research_cache.sqlite corrupt ({$qc}).");
            }

            $srcSha = (string)hash_file('sha256', $legacy);
            $archivePath = $this->pathResolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'archive' . DIRECTORY_SEPARATOR . 'research_cache.sqlite.retired.bak';
            if (!is_dir(dirname($archivePath))) {
                mkdir(dirname($archivePath), 0755, true);
            }
            if (!file_exists($archivePath)) {
                if (PHP_OS_FAMILY === 'Windows') {
                    $this->fsGuard->archiveFileNonOverwriting($legacy, $archivePath, true);
                } elseif (!copy($legacy, $archivePath)) {
                    throw new PersistenceCorruptionException('Failed archiving legacy research_cache.sqlite.');
                }
                @chmod($archivePath, 0444);
            }
            if (!hash_equals($srcSha, (string)hash_file('sha256', $archivePath))) {
                throw new PersistenceCorruptionException('HARD_LOCK: Archived research_cache.sqlite.retired.bak checksum mismatch.');
            }
            foreach (['', '-wal', '-shm'] as $suffix) {
                $p = $legacy . $suffix;
                if (is_file($p)) {
                    unlink($p);
                }
            }
            $stmt = $pdo->prepare("INSERT OR REPLACE INTO uaos_system_flags (flag_key, flag_value, updated_at_utc) VALUES ('research_cache_retired', :v, :t)");
            $stmt->execute([':v' => $srcSha, ':t' => gmdate('Y-m-d\TH:i:s\Z')]);
            return true;
        } finally {
            flock($lockFp, LOCK_UN);
            fclose($lockFp);
        }
    }
}
