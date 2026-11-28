<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Durable SQLite WAL persistence store providing atomic exactly-once nonce consumption.
 */
interface NonceStoreInterface
{
    public function consumeNonce(string $nonce, string $taskId, int $expiresAt): bool;

    public function armPendingCommit(
        string $nonce,
        string $taskId,
        string $runId,
        string $intentId,
        string $keyId,
        string $operation,
        int $expiresAt
    ): void;

    public function finalizeCommit(string $nonce, string $commitStatus = 'COMMITTED'): void;

    public function isConsumed(string $nonce): bool;

    /**
     * @return array<string, mixed>|null
     */
    public function getNonceRecord(string $nonce): ?array;

    public function getSchemaMeta(string $key): ?string;

    public function pruneExpired(int $now): int;

    /**
     * @return array<string, mixed>
     */
    public function getDiagnostics(): array;
}
