<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Execution;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\ExecutionSessionInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\LlmBudgetPolicy;
use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\DTO\LlmResponse;
use UniversalAgentOS\Exceptions\ExecutionSessionException;

/**
 * Persistent bounded LLM execution session tracking turns, usage, and CANCEL_RUN abort checks (REM-B-02).
 */
final class ExecutionSession implements ExecutionSessionInterface
{
    private string $sessionId = '';
    private string $runId = '';
    private string $taskId = '';
    private LlmBudgetPolicy $policy;
    private int $turnCount = 0;
    private bool $cancelled = false;
    private bool $started = false;
    private readonly LlmUsageBudgetGuard $budgetGuard;

    public function __construct(
        private readonly TaskRunRepositoryInterface $taskRuns,
        private readonly AuditLogWriterInterface $auditWriter,
        ?LlmUsageBudgetGuard $budgetGuard = null
    ) {
        $this->policy = new LlmBudgetPolicy();
        $this->budgetGuard = $budgetGuard ?? new LlmUsageBudgetGuard($taskRuns);
    }

    public function beginSession(string $runId, string $taskId, ?LlmBudgetPolicy $policy = null): string
    {
        $this->runId = $runId;
        $this->taskId = $taskId;
        $this->policy = $policy ?? new LlmBudgetPolicy();
        $this->sessionId = 'sess-' . bin2hex(random_bytes(8));
        $this->turnCount = 0;
        $this->cancelled = false;
        $this->started = true;
        $this->auditWriter->appendEvent($runId, 'EXECUTION_SESSION_STARTED', ['session_id' => $this->sessionId, 'task_id' => $taskId]);
        return $this->sessionId;
    }

    public function assertWithinBudget(LlmRequest $request): void
    {
        if (!$this->started) { throw new ExecutionSessionException('Execution session not initialized.'); }
        if ($this->isCancellationRequested()) { throw new ExecutionSessionException("Execution cancelled by CANCEL_RUN prior to LLM dispatch."); }
        $this->budgetGuard->assertAllowed($this->sessionId, max(1, $this->turnCount), $request, $this->policy);
    }

    public function recordUsage(LlmResponse $response): void
    {
        if (!$this->started) { throw new ExecutionSessionException('Cannot record LLM usage on unstarted session.'); }
        $this->taskRuns->recordLlmUsage($this->runId, $this->sessionId, $response);
    }

    public function requestAbort(string $taskId, string $mode, string $reason): void
    {
        $this->taskRuns->setSystemFlag('CANCEL_RUN:' . $this->runId, $mode . ':' . $reason);
        $this->taskRuns->setSystemFlag('CANCEL_RUN_TASK:' . $taskId, $mode . ':' . $reason);
        $this->auditWriter->appendEvent($this->runId !== '' ? $this->runId : $taskId, 'CANCEL_RUN_SIGNALED', ['task_id' => $taskId, 'mode' => $mode, 'reason' => $reason]);
    }

    public function isCancellationRequested(): bool
    {
        if ($this->cancelled) { return true; }
        if ($this->taskRuns->getSystemFlag('CANCEL_RUN:' . $this->runId) !== null || $this->taskRuns->getSystemFlag('CANCEL_RUN_TASK:' . $this->taskId) !== null) {
            return true;
        }
        $global = $this->taskRuns->getSystemFlag('CANCEL_RUN');
        return $global !== null && ($global === $this->runId || $global === $this->taskId || $global === 'ALL');
    }

    public function markCancelled(string $reason): void
    {
        $this->cancelled = true;
        $this->auditWriter->appendEvent($this->runId !== '' ? $this->runId : 'CANCEL', 'EXECUTION_CANCELLED', ['session_id' => $this->sessionId, 'reason' => $reason]);
    }

    public function getSessionId(): string { return $this->sessionId; }
    public function getRunId(): string { return $this->runId; }
    public function getTurnCount(): int { return $this->turnCount; }
    public function incrementTurn(): int { return ++$this->turnCount; }
}
