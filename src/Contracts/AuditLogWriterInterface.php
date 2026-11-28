<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\AuditEvent;

/**
 * Append-only SHA-256 hash-chained audit event writer for run logs (REM-F-01).
 */
interface AuditLogWriterInterface
{
    /**
     * Appends one immutable hash-chained event to the run log under exclusive lock.
     *
     * @param array<string, mixed> $payload
     * @throws \UniversalAgentOS\Exceptions\AuditWriteException
     */
    public function appendEvent(
        string $runId,
        string $eventType,
        array $payload,
        ?string $idempotencyKey = null
    ): AuditEvent;

    /**
     * Returns current monotonic sequence and head hash ['seq' => int, 'head_hash' => string] for a run.
     *
     * @return array{seq: int, head_hash: string}
     */
    public function getChainHead(string $runId): array;
}
