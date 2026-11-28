<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit\Anchor;

use PDO;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\M2mKeyring;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Exceptions\NonceReplayException;
use UniversalAgentOS\Persistence\SqliteWalConnectionFactory;

/**
 * Isolated WAL+FULL anchor ledger storing monotonic checkpoints and (channel, key_id, nonce) replay state (REM-F-02).
 */
final class AnchorLedgerRepository
{
    private ?PDO $pdo = null;
    private string $dbPath;
    private PathResolverInterface $pathResolver;

    public function __construct(PathResolverInterface $pathResolver, ?string $overrideDbPath = null)
    {
        $this->pathResolver = $pathResolver;
        $this->dbPath = $overrideDbPath ?? ($pathResolver->getProgramDataProjectDir() . DIRECTORY_SEPARATOR . 'audit-anchors' . DIRECTORY_SEPARATOR . 'anchors.sqlite');
    }

    public function isHardLocked(): bool
    {
        $stmt = $this->pdo()->prepare("SELECT flag_value FROM anchor_system_flags WHERE flag_key = 'HARD_LOCK' LIMIT 1");
        $stmt->execute();
        return $stmt->fetchColumn() === '1';
    }

    public function setHardLock(string $reason): void
    {
        $this->pdo()->prepare("INSERT OR REPLACE INTO anchor_system_flags(flag_key, flag_value, updated_at_utc) VALUES('HARD_LOCK', '1', :ts), ('HARD_LOCK_REASON', :r, :ts)")->execute([':ts' => time(), ':r' => $reason]);
    }

    public function consumeIpcNonce(string $channel, string $keyId, string $nonce, int $expiresAtUtc, int $nowUtc): void
    {
        try {
            $this->pdo()->prepare('INSERT INTO ipc_seen_nonces(channel, key_id, nonce, seen_at_utc, expires_at_utc) VALUES(:c, :k, :n, :s, :e)')->execute([':c' => $channel, ':k' => $keyId, ':n' => $nonce, ':s' => $nowUtc, ':e' => $expiresAtUtc]);
        } catch (\PDOException $e) {
            if (str_contains($e->getMessage(), 'UNIQUE') || str_contains($e->getMessage(), 'PRIMARY KEY')) {
                throw new NonceReplayException("IPC replay detected for ({$channel}, {$keyId}, {$nonce}).", 0, $e);
            }
            throw $e;
        }
    }

    /** Compromise purge defense (B-03): deletes old kid nonces ONLY when previous_kid is removed from keyring. */
    public function purgeObsoleteNoncesAfterKeyDestruction(M2mKeyring $currentKeyring, string $destroyedKid, int $nowUtc): int
    {
        if ($currentKeyring->previousKid === $destroyedKid || $currentKeyring->activeKid === $destroyedKid) {
            throw new KeyConfigurationException("Refusing to purge ipc_seen_nonces for '{$destroyedKid}' while key still active or previous_kid exists.", KeyConfigurationException::CODE_KEY_COMPROMISED);
        }
        $stmt = $this->pdo()->prepare('DELETE FROM ipc_seen_nonces WHERE channel = :c AND key_id = :k');
        $stmt->execute([':c' => $currentKeyring->channel, ':k' => $destroyedKid]);
        return $stmt->rowCount();
    }

    /** @return array<string, mixed>|null */
    public function findRunAnchorHead(string $runId): ?array
    {
        $stmt = $this->pdo()->prepare('SELECT * FROM audit_anchors WHERE run_id = :r ORDER BY seq DESC LIMIT 1');
        $stmt->execute([':r' => $runId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $row : null;
    }

    /**
     * @param callable():string $buildSignedReceiptJson
     * @return array{idempotent_replay: bool, receipt_json: string, remote_object_key: ?string}
     */
    public function commitAnchorIdempotent(AuditAnchorSubmission $sub, string $requestNonceEcho, callable $buildSignedReceiptJson, ?string $remoteObjectKey = null): array
    {
        $pdo = $this->pdo();
        $pdo->exec('BEGIN IMMEDIATE');
        try {
            $stmt = $pdo->prepare('SELECT * FROM audit_anchors WHERE request_id = :req LIMIT 1');
            $stmt->execute([':req' => $sub->requestId]);
            $existing = $stmt->fetch(PDO::FETCH_ASSOC);
            if (is_array($existing)) {
                if ((string)$existing['run_id'] !== $sub->runId || (int)$existing['seq'] !== $sub->seq || !hash_equals((string)$existing['chain_head_hash'], $sub->chainHeadHash) || !hash_equals((string)$existing['payload_summary_hash'], $sub->payloadSummaryHash)) {
                    $this->recordConflictAndLock($pdo, $sub, 'AUDIT_CONFLICT_REWRITE_ATTEMPT: request_id payload mismatch.');
                    $pdo->exec('COMMIT');
                    throw new AuditTamperException(AuditTamperException::CODE_AUDIT_CONFLICT_REWRITE_ATTEMPT . ': Reused request_id conflict.');
                }
                $pdo->exec('COMMIT');
                return ['idempotent_replay' => true, 'receipt_json' => (string)$existing['receipt_json'], 'remote_object_key' => $existing['remote_object_key'] ?: null];
            }
            $head = $this->findRunAnchorHead($sub->runId);
            $lastSeq = is_array($head) ? (int)$head['seq'] : -1;
            if ($sub->seq <= $lastSeq) {
                $this->recordConflictAndLock($pdo, $sub, 'AUDIT_CONFLICT_REWRITE_ATTEMPT: Non-monotonic sequence overwrite.');
                $pdo->exec('COMMIT');
                throw new AuditTamperException(AuditTamperException::CODE_AUDIT_CONFLICT_REWRITE_ATTEMPT . ': Anchored sequence regression.');
            }
            if ($sub->prevAnchorSeq !== $lastSeq) {
                $pdo->exec('ROLLBACK');
                throw new AuditTamperException("AUDIT_CHAIN_GAP: Expected prev_anchor_seq={$lastSeq}, got {$sub->prevAnchorSeq}.");
            }
            $receiptJson = $buildSignedReceiptJson();
            $pdo->prepare('INSERT INTO audit_anchors(run_id, seq, chain_head_hash, payload_summary_hash, request_id, request_nonce_echo, receipt_json, remote_replicated, remote_object_key, created_at_utc) VALUES(:r, :s, :h, :p, :req, :ne, :rj, 0, :ok, :ts)')
                ->execute([':r' => $sub->runId, ':s' => $sub->seq, ':h' => $sub->chainHeadHash, ':p' => $sub->payloadSummaryHash, ':req' => $sub->requestId, ':ne' => $requestNonceEcho, ':rj' => $receiptJson, ':ok' => $remoteObjectKey, ':ts' => time()]);
            $pdo->exec('COMMIT');
            return ['idempotent_replay' => false, 'receipt_json' => $receiptJson, 'remote_object_key' => $remoteObjectKey];
        } catch (\Throwable $e) {
            if ($pdo->inTransaction()) { $pdo->exec('ROLLBACK'); }
            throw $e;
        }
    }

    public function markRemoteReplicated(string $runId, int $seq, string $remoteObjectKey): void
    {
        $this->pdo()->prepare('UPDATE audit_anchors SET remote_replicated = 1, remote_object_key = :k WHERE run_id = :r AND seq = :s')->execute([':k' => $remoteObjectKey, ':r' => $runId, ':s' => $seq]);
    }

    /** @return array<int, array<string, mixed>> */
    public function listUnreplicatedAnchors(): array
    {
        return $this->pdo()->query('SELECT * FROM audit_anchors WHERE remote_replicated = 0 ORDER BY created_at_utc ASC')->fetchAll(PDO::FETCH_ASSOC) ?: [];
    }

    private function recordConflictAndLock(PDO $pdo, AuditAnchorSubmission $sub, string $reason): void
    {
        $pdo->prepare('INSERT INTO anchor_security_conflicts(conflict_id, run_id, seq, request_id, reason, recorded_at_utc) VALUES(:id, :r, :s, :req, :rsn, :ts)')->execute([':id' => bin2hex(random_bytes(8)), ':r' => $sub->runId, ':s' => $sub->seq, ':req' => $sub->requestId, ':rsn' => $reason, ':ts' => time()]);
        $pdo->prepare("INSERT OR REPLACE INTO anchor_system_flags(flag_key, flag_value, updated_at_utc) VALUES('HARD_LOCK', '1', :ts)")->execute([':ts' => time()]);
    }

    private function pdo(): PDO
    {
        if ($this->pdo === null) {
            $this->pdo = SqliteWalConnectionFactory::openRawWal($this->dbPath, $this->pathResolver);
            foreach ([
                'CREATE TABLE IF NOT EXISTS audit_anchors (run_id TEXT NOT NULL, seq INTEGER NOT NULL, chain_head_hash TEXT NOT NULL, payload_summary_hash TEXT NOT NULL, request_id TEXT NOT NULL UNIQUE, request_nonce_echo TEXT NOT NULL, receipt_json TEXT NOT NULL, remote_replicated INTEGER NOT NULL DEFAULT 0, remote_object_key TEXT NULL, created_at_utc INTEGER NOT NULL, PRIMARY KEY (run_id, seq))',
                'CREATE TABLE IF NOT EXISTS ipc_seen_nonces (channel TEXT NOT NULL, key_id TEXT NOT NULL, nonce TEXT NOT NULL, seen_at_utc INTEGER NOT NULL, expires_at_utc INTEGER NOT NULL, PRIMARY KEY (channel, key_id, nonce))',
                'CREATE TABLE IF NOT EXISTS anchor_security_conflicts (conflict_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, seq INTEGER NOT NULL, request_id TEXT NOT NULL, reason TEXT NOT NULL, recorded_at_utc INTEGER NOT NULL)',
                'CREATE TABLE IF NOT EXISTS anchor_system_flags (flag_key TEXT PRIMARY KEY, flag_value TEXT NOT NULL, updated_at_utc INTEGER NOT NULL)',
            ] as $sql) { $this->pdo->exec($sql); }
        }
        return $this->pdo;
    }
}
