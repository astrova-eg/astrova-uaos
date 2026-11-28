<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\TaskRunRecord;

/**
 * Atomic Section 11 run-state persistence enforcing legal StageOutcomeMapper transitions (REM-B-03).
 */
final class RunStateRepository
{
    public function __construct(
        private readonly TaskRunRepositoryInterface $taskRuns,
        private readonly ?AuditLogWriterInterface $auditWriter = null,
        private readonly StageOutcomeMapper $mapper = new StageOutcomeMapper()
    ) {
    }

    public function startRun(string $runId, string $taskId, string $agentId, int $stage = 1): TaskRunRecord
    {
        $rec = new TaskRunRecord($runId, $taskId, $agentId, StageOutcomeMapper::STATE_INIT, $stage, 'PENDING', null, gmdate('Y-m-d\TH:i:s\Z'));
        $this->taskRuns->saveRun($rec);
        $this->auditWriter?->appendEvent($runId, 'RUN_INITIALIZED', ['task_id' => $taskId, 'agent_id' => $agentId, 'stage' => $stage]);
        return $rec;
    }

    public function transition(string $runId, string $fromState, string $toState, ?int $stage = null, ?string $summary = null): void
    {
        $this->mapper->assertTransitionAllowed($fromState, $toState);
        $this->taskRuns->transitionRunStatus($runId, $fromState, $toState, $stage, $summary);
        $this->auditWriter?->appendEvent($runId, 'RUN_STATE_TRANSITION', ['from' => $fromState, 'to' => $toState, 'stage' => $stage, 'summary' => $summary]);
    }

    public function findRun(string $runId): ?TaskRunRecord
    {
        return $this->taskRuns->findRun($runId);
    }

    /** @return array<int, string> */
    public function markInflightRunsInterrupted(): array
    {
        $marked = [];
        foreach ([StageOutcomeMapper::STATE_EXECUTING, StageOutcomeMapper::STATE_VERIFYING] as $inflight) {
            foreach ($this->taskRuns->findRunsByStatus($inflight) as $rec) {
                $this->transition($rec->runId, $inflight, StageOutcomeMapper::STATE_INTERRUPTED_CRASH_RECOVERY, $rec->stage, 'Recovered dirty in-flight run after crash/restart');
                $marked[] = $rec->runId;
            }
        }
        return $marked;
    }
}
