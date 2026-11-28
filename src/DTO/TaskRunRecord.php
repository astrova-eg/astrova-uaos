<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Authoritative persisted state row representation for uaos.sqlite::uaos_task_runs.
 */
readonly class TaskRunRecord
{
    /**
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        public string $runId,
        public string $taskId,
        public string $agentId,
        public string $status,
        public int $stage,
        public string $auditConfirmationState = 'PENDING',
        public ?string $parentRunId = null,
        public string $startedAtUtc = '',
        public string $updatedAtUtc = '',
        public ?string $completedAtUtc = null,
        public ?string $summary = null,
        public array $metadata = []
    ) {
    }
}
