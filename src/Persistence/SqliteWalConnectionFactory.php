<?php

declare(strict_types=1);

namespace UniversalAgentOS\Persistence;

use PDO;
use PDOException;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\NonceStoreUnavailableException;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;

/**
 * Authoritative WAL connection factory for .agent-os/state/uaos.sqlite (B-01 / B-02).
 */
final class SqliteWalConnectionFactory
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly ?string $overrideDbPath = null
    ) {
    }

    public function getDatabasePath(): string
    {
        return $this->overrideDbPath
            ?? ($this->pathResolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'uaos.sqlite');
    }

    public static function openRawWal(string $dbPath, PathResolverInterface $pathResolver): PDO
    {
        return (new self($pathResolver, $dbPath))->openValidatedConnection(false);
    }

    public function openV1Connection(): PDO
    {
        return $this->openValidatedConnection(true);
    }

    private function openValidatedConnection(bool $initV1): PDO
    {
        if (!class_exists(PDO::class) || !in_array('sqlite', PDO::getAvailableDrivers(), true)) {
            throw new NonceStoreUnavailableException('Required ext-pdo_sqlite driver is unavailable; JSON fallback is prohibited.');
        }

        $dbPath = $this->getDatabasePath();
        $dir = dirname($dbPath);
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }

        try {
            $pdo = new PDO('sqlite:' . $dbPath);
            $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
            $pdo->exec('PRAGMA busy_timeout = 5000;');
            $pdo->exec('PRAGMA journal_mode = WAL;');
            $pdo->exec('PRAGMA synchronous = FULL;');
            $pdo->exec('PRAGMA foreign_keys = ON;');
            $this->assertQuickCheck($pdo, $dbPath);
            if ($initV1) {
                $this->ensureV1Schema($pdo);
            }
            return $pdo;
        } catch (PersistenceCorruptionException $e) {
            throw $e;
        } catch (PDOException $e) {
            $msg = strtolower($e->getMessage());
            if (str_contains($msg, 'malformed') || str_contains($msg, 'corrupt') || str_contains($msg, 'not a database') || str_contains($msg, 'encrypted')) {
                $this->preserveForensicSnapshot($dbPath);
                throw new PersistenceCorruptionException('HARD_LOCK: uaos.sqlite corruption detected: ' . $e->getMessage(), 'HARD_LOCK', 0, $e);
            }
            throw new NonceStoreUnavailableException('Failed opening authoritative uaos.sqlite: ' . $e->getMessage(), 'NONCE_STORE_UNAVAILABLE', 0, $e);
        }
    }

    private function assertQuickCheck(PDO $pdo, string $dbPath): void
    {
        $row = $pdo->query('PRAGMA quick_check;')->fetchColumn();
        if ($row !== 'ok') {
            $this->preserveForensicSnapshot($dbPath);
            throw new PersistenceCorruptionException("HARD_LOCK: PRAGMA quick_check failed on uaos.sqlite: {$row}");
        }
    }

    private function ensureV1Schema(PDO $pdo): void
    {
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS uaos_schema_meta ('
            . 'key TEXT PRIMARY KEY, '
            . 'value TEXT NOT NULL'
            . ');'
        );
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS consumed_nonces ('
            . 'nonce TEXT PRIMARY KEY, '
            . 'task_id TEXT NOT NULL, '
            . 'run_id TEXT NOT NULL DEFAULT "", '
            . 'intent_id TEXT NOT NULL DEFAULT "", '
            . 'key_id TEXT NOT NULL DEFAULT "", '
            . 'operation TEXT NOT NULL DEFAULT "STAGE_ADVANCE", '
            . 'commit_status TEXT NOT NULL DEFAULT "COMMITTED", '
            . 'consumed_at INTEGER NOT NULL, '
            . 'expires_at INTEGER NOT NULL'
            . ');'
        );
        $pdo->exec(
            'CREATE TABLE IF NOT EXISTS ipc_seen_nonces ('
            . 'channel TEXT NOT NULL, '
            . 'key_id TEXT NOT NULL, '
            . 'nonce TEXT NOT NULL, '
            . 'expires_at_utc INTEGER NOT NULL, '
            . 'PRIMARY KEY (channel, key_id, nonce)'
            . ');'
        );
        $pdo->exec("INSERT OR IGNORE INTO uaos_schema_meta (key, value) VALUES ('schema_version', '1')");
    }

    private function preserveForensicSnapshot(string $dbPath): void
    {
        $recoveryDir = $this->pathResolver->getProjectAuditRecoveryDir();
        if (!is_dir($recoveryDir)) {
            @mkdir($recoveryDir, 0755, true);
        }
        $ts = gmdate('Ymd\THis\Z');
        foreach (['', '-wal', '-shm'] as $suffix) {
            $src = $dbPath . $suffix;
            if (is_file($src)) {
                @copy($src, $recoveryDir . DIRECTORY_SEPARATOR . basename($src) . ".corrupt.{$ts}.evid");
            }
        }
    }
}
