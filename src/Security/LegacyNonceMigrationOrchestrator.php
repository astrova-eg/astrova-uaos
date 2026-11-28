<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use PDO;
use PDOException;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\NonceMigrationConflictException;
use UniversalAgentOS\Exceptions\NonceStoreUnavailableException;

/**
 * Phase A of B-01: crash-safe single-tx data migration from legacy nonces.sqlite into uaos.sqlite.
 */
final class LegacyNonceMigrationOrchestrator
{
    public function __construct(private readonly PathResolverInterface $pathResolver)
    {
    }

    /**
     * @param callable(string):void|null $crashHook Optional deterministic test fault-injection point
     */
    public function runPhaseAIfNeeded(PDO $uaosPdo, string $legacySqlitePath, ?callable $crashHook = null): void
    {
        $dataState = $this->getMeta($uaosPdo, 'legacy_data_migration_state');
        if ($dataState === 'DATA_COMMITTED') {
            return;
        }

        if (!is_file($legacySqlitePath)) {
            if ($dataState === null) {
                $this->setMeta($uaosPdo, 'legacy_data_migration_state', 'NOT_NEEDED');
                $this->setMeta($uaosPdo, 'legacy_archival_state', 'NOT_NEEDED');
            }
            return;
        }

        $this->setMeta($uaosPdo, 'legacy_data_migration_state', 'PENDING');
        if ($crashHook !== null) {
            $crashHook('T0_BEFORE_CHECKPOINT');
        }

        [$rows, $mainSha256] = $this->readVerifiedLegacyRows($legacySqlitePath);
        $digest = $this->computeDigest($rows);

        try {
            $uaosPdo->exec('BEGIN IMMEDIATE;');
            $this->insertLegacyRows($uaosPdo, $rows, $crashHook);
            $this->upsertMeta($uaosPdo, 'legacy_migration_digest_sha256', $digest);
            $this->upsertMeta($uaosPdo, 'legacy_source_row_count', (string)count($rows));
            $this->upsertMeta($uaosPdo, 'legacy_source_main_sha256', $mainSha256);
            $this->upsertMeta($uaosPdo, 'legacy_data_migration_state', 'DATA_COMMITTED');
            $this->upsertMeta($uaosPdo, 'legacy_archival_state', 'PENDING_ARCHIVAL');
            $uaosPdo->exec('COMMIT;');
        } catch (NonceMigrationConflictException $e) {
            if ($uaosPdo->inTransaction()) {
                $uaosPdo->exec('ROLLBACK;');
            }
            throw $e;
        } catch (\Throwable $e) {
            if ($uaosPdo->inTransaction()) {
                $uaosPdo->exec('ROLLBACK;');
            }
            throw new NonceStoreUnavailableException('Phase A legacy nonce migration aborted: ' . $e->getMessage(), 'NONCE_STORE_UNAVAILABLE', 0, $e);
        }

        if ($crashHook !== null) {
            $crashHook('T2_POST_DATA_COMMITTED');
        }
    }

    /**
     * @return array{0: array<int, array<string, mixed>>, 1: string}
     */
    private function readVerifiedLegacyRows(string $legacySqlitePath): array
    {
        try {
            $legacyPdo = new PDO('sqlite:' . $legacySqlitePath);
            $legacyPdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
            $legacyPdo->exec('PRAGMA busy_timeout = 5000;');
            $legacyPdo->exec('PRAGMA wal_checkpoint(TRUNCATE);');
            $qc = $legacyPdo->query('PRAGMA quick_check;')->fetchColumn();
            if ($qc !== 'ok') {
                throw new NonceMigrationConflictException("Legacy nonces.sqlite failed quick_check: {$qc}");
            }
            $rows = $legacyPdo->query('SELECT nonce, task_id, consumed_at, expires_at FROM consumed_nonces ORDER BY nonce ASC')
                ->fetchAll(PDO::FETCH_ASSOC);
            $legacyPdo = null;
        } catch (NonceMigrationConflictException $e) {
            throw $e;
        } catch (PDOException $e) {
            throw new NonceStoreUnavailableException('Failed reading legacy nonces.sqlite: ' . $e->getMessage(), 'NONCE_STORE_UNAVAILABLE', 0, $e);
        }

        $mainSha256 = hash_file('sha256', $legacySqlitePath);
        if (!is_string($mainSha256)) {
            throw new NonceStoreUnavailableException('Failed hashing legacy nonces.sqlite bytes.');
        }
        return [is_array($rows) ? $rows : [], $mainSha256];
    }

    /** @param array<int, array<string, mixed>> $rows */
    private function insertLegacyRows(PDO $uaosPdo, array $rows, ?callable $crashHook): void
    {
        $select = $uaosPdo->prepare('SELECT nonce, task_id, consumed_at, expires_at, commit_status FROM consumed_nonces WHERE nonce = :n');
        $insert = $uaosPdo->prepare('INSERT INTO consumed_nonces (nonce, task_id, run_id, intent_id, key_id, operation, commit_status, consumed_at, expires_at) VALUES (:n, :t, "legacy-migration", "", "legacy", "LEGACY", "COMMITTED", :c, :e)');

        foreach ($rows as $idx => $row) {
            [$n, $t, $c, $e] = [(string)$row['nonce'], (string)$row['task_id'], (int)$row['consumed_at'], (int)$row['expires_at']];
            $select->execute([':n' => $n]);
            $existing = $select->fetch(PDO::FETCH_ASSOC);
            if (is_array($existing)) {
                if ((string)$existing['task_id'] !== $t || (int)$existing['consumed_at'] !== $c || (int)$existing['expires_at'] !== $e || (string)$existing['commit_status'] !== 'COMMITTED') {
                    throw new NonceMigrationConflictException("4-column conflict on migrated nonce '{$n}'.");
                }
                continue;
            }
            $insert->execute([':n' => $n, ':t' => $t, ':c' => $c, ':e' => $e]);
            if ($crashHook !== null && $idx === 0) { $crashHook('T1_MID_BATCH_BEFORE_COMMIT'); }
        }
    }

    /** @param array<int, array<string, mixed>> $rows */
    private function computeDigest(array $rows): string
    {
        return hash('sha256', implode("\n", array_map(static fn (array $r): string => "{$r['nonce']}|{$r['task_id']}|{$r['consumed_at']}|{$r['expires_at']}", $rows)));
    }

    private function getMeta(PDO $pdo, string $key): ?string
    {
        $stmt = $pdo->prepare('SELECT value FROM uaos_schema_meta WHERE key = :k');
        $stmt->execute([':k' => $key]);
        $val = $stmt->fetchColumn();
        return is_string($val) ? $val : null;
    }

    private function setMeta(PDO $pdo, string $key, string $val): void
    {
        $pdo->prepare('INSERT OR REPLACE INTO uaos_schema_meta (key, value) VALUES (:k, :v)')->execute([':k' => $key, ':v' => $val]);
    }

    private function upsertMeta(PDO $pdo, string $key, string $val): void { $this->setMeta($pdo, $key, $val); }
}
