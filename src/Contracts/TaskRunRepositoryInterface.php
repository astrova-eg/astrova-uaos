<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\HandoffGrant;
use UniversalAgentOS\DTO\LlmResponse;
use UniversalAgentOS\DTO\TaskRunRecord;
use UniversalAgentOS\DTO\VerificationRunResult;

/**
 * Unified SQLite persistence repository for task runs, gates, handoffs, verifications, and LLM usage.
 */
interface TaskRunRepositoryInterface
{
    public function saveRun(TaskRunRecord $record): void;

    public function findRun(string $runId): ?TaskRunRecord;

    public function findLatestRunByTaskId(string $taskId): ?TaskRunRecord;

    public function transitionRunStatus(
        string $runId,
        string $expectedCurrentStatus,
        string $nextStatus,
        ?int $stage = null,
        ?string $summary = null
    ): void;

    /**
     * @return array<int, TaskRunRecord>
     */
    public function findRunsByStatus(string $status): array;

    public function saveGateCertificate(GateCertificate $certificate): void;

    public function findLatestPassedGateCertificate(string $runId, int $gateIndex): ?GateCertificate;

    /**
     * @return array<int, GateCertificate>
     */
    public function listGateCertificates(string $runId): array;

    public function saveHandoff(HandoffGrant $grant): void;

    /**
     * @return array<int, HandoffGrant>
     */
    public function listHandoffLineage(string $rootRunId): array;

    public function saveVerificationResult(VerificationRunResult $result): void;

    /**
     * @return array<int, VerificationRunResult>
     */
    public function findVerificationResults(string $runId): array;

    public function recordLlmUsage(string $runId, string $sessionId, LlmResponse $response): void;

    /**
     * @return array{requests: int, input_tokens: int, output_tokens: int, cost_microusd: int}
     */
    public function getSessionLlmUsage(string $sessionId): array;

    public function getDailyProjectCostMicroUsd(string $dayUtc): int;

    public function setSystemFlag(string $key, string $value): void;

    public function getSystemFlag(string $key): ?string;
}
