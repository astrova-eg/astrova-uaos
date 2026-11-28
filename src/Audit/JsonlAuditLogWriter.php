<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\DTO\AuditEvent;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\AuditWriteException;

/**
 * Append-only exclusive-flock JSONL audit chain writer for run logs (REM-F-01).
 */
final class JsonlAuditLogWriter implements AuditLogWriterInterface
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly AuditEventHasher $hasher = new AuditEventHasher()
    ) {
    }

    public function appendEvent(string $runId, string $eventType, array $payload, ?string $idempotencyKey = null): AuditEvent
    {
        $fh = $this->openLocked($this->resolveRunLogPath($runId));
        try {
            $scan = $this->scanExistingTail($fh, $runId, $idempotencyKey);
            if ($scan['matched'] instanceof AuditEvent) {
                $matched = $scan['matched'];
                if ($matched->eventType !== $eventType || $matched->payload !== $this->hasher->sanitizeForAudit($payload)) {
                    throw new AuditTamperException(AuditTamperException::CODE_AUDIT_CONFLICT_REWRITE_ATTEMPT . ": Duplicate idempotency_key '{$idempotencyKey}' payload mismatch.");
                }
                return $matched;
            }
            $event = $this->hasher->buildEvent($runId, $scan['last_seq'] + 1, $scan['head_hash'], gmdate('Y-m-d\TH:i:s\Z'), $eventType, $payload, $idempotencyKey);
            $line = $this->hasher->encodeEventLine($event) . "\n";
            if (fseek($fh, 0, SEEK_END) !== 0 || fwrite($fh, $line) !== strlen($line) || !fflush($fh)) {
                throw new AuditWriteException("Audit seek/write/flush failure on '{$runId}'.");
            }
            return $event;
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    public function getChainHead(string $runId): array
    {
        $path = $this->resolveRunLogPath($runId);
        if (!is_file($path)) {
            return ['seq' => -1, 'head_hash' => AuditEventHasher::GENESIS_PREV_HASH];
        }
        $fh = @fopen($path, 'rb');
        if ($fh === false || !flock($fh, LOCK_SH)) {
            if (is_resource($fh)) {
                fclose($fh);
            }
            throw new AuditWriteException("Unable to read audit chain head for '{$runId}'.");
        }
        try {
            $scan = $this->scanExistingTail($fh, $runId, null);
            return ['seq' => $scan['last_seq'], 'head_hash' => $scan['head_hash']];
        } finally {
            flock($fh, LOCK_UN);
            fclose($fh);
        }
    }

    private function resolveRunLogPath(string $runId): string
    {
        if (preg_match('/^[A-Za-z0-9_.\-]{1,96}$/', $runId) !== 1 || $runId === '.' || $runId === '..') {
            throw new AuditWriteException("Invalid run identifier '{$runId}' for audit path.");
        }
        $runsDir = $this->pathResolver->getProjectAuditRunsDir();
        if (!is_dir($runsDir) && !@mkdir($runsDir, 0755, true) && !is_dir($runsDir)) {
            throw new AuditWriteException("Failed creating audit runs directory '{$runsDir}'.");
        }
        return $runsDir . DIRECTORY_SEPARATOR . $runId . '.jsonl';
    }

    /** @return resource */
    private function openLocked(string $path)
    {
        if (is_file($path) && !is_writable($path)) {
            throw new AuditWriteException("Audit log file is read-only or not writable: {$path}");
        }
        $fh = @fopen($path, 'c+b');
        if ($fh === false) {
            throw new AuditWriteException("Cannot open audit log for append: {$path}");
        }
        if (!flock($fh, LOCK_EX)) {
            fclose($fh);
            throw new AuditWriteException("Cannot acquire exclusive flock on audit log: {$path}");
        }
        return $fh;
    }

    /**
     * @param resource $fh
     * @return array{last_seq: int, head_hash: string, matched: ?AuditEvent}
     */
    private function scanExistingTail($fh, string $runId, ?string $idempotencyKey): array
    {
        rewind($fh);
        $lastSeq = -1;
        $headHash = AuditEventHasher::GENESIS_PREV_HASH;
        $matched = null;

        while (($rawLine = fgets($fh)) !== false) {
            $line = rtrim($rawLine, "\r\n");
            if ($line === '') {
                continue;
            }
            if (!str_ends_with($rawLine, "\n")) {
                throw new AuditWriteException("Detected truncated trailing audit record in '{$runId}'.");
            }
            $d = json_decode($line, true);
            if (!is_array($d) || !isset($d['seq'], $d['entry_hash'], $d['prev_hash'])) {
                throw new AuditWriteException("Malformed audit log line encountered while tail-scanning '{$runId}'.");
            }
            if ((int)$d['seq'] !== $lastSeq + 1 || !hash_equals($headHash, (string)$d['prev_hash'])) {
                throw new AuditWriteException("Non-monotonic sequence detected in '{$runId}'.");
            }
            $lastSeq = (int)$d['seq'];
            $headHash = (string)$d['entry_hash'];

            if ($idempotencyKey !== null && ($d['idempotency_key'] ?? null) === $idempotencyKey) {
                $matched = new AuditEvent(
                    (string)$d['run_id'],
                    $lastSeq,
                    (string)$d['prev_hash'],
                    $headHash,
                    (string)$d['timestamp_utc'],
                    (string)$d['event_type'],
                    is_array($d['payload'] ?? null) ? $d['payload'] : [],
                    $idempotencyKey
                );
            }
        }
        return ['last_seq' => $lastSeq, 'head_hash' => $headHash, 'matched' => $matched];
    }
}
