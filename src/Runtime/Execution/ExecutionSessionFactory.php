<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Execution;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\ExecutionSessionInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\LlmBudgetPolicy;

/**
 * Creates initialized ExecutionSession instances wired to uaos.sqlite persistence and audit (REM-B-02).
 */
final class ExecutionSessionFactory
{
    public function __construct(
        private readonly TaskRunRepositoryInterface $taskRuns,
        private readonly AuditLogWriterInterface $auditWriter
    ) {
    }

    public function createStarted(string $runId, string $taskId, ?LlmBudgetPolicy $policy = null): ExecutionSessionInterface
    {
        $session = new ExecutionSession($this->taskRuns, $this->auditWriter);
        $session->beginSession($runId, $taskId, $policy);
        return $session;
    }
}
