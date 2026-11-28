<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use Throwable;
use UniversalAgentOS\Adapters\Persistence\OutboxResultRecorder;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\AgentExecutorInterface;
use UniversalAgentOS\Contracts\Audit\ResultAuditReconcilerInterface;
use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\GateCoordinatorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\SkillEngineInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Contracts\VerificationRunnerInterface;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Research\Contracts\ResearchEngineInterface;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Runtime\Execution\ExecutionSessionFactory;

/**
 * Truthful Section 11 Orchestrator driving Gates 0-5, VerificationRunner, AgentExecutor, and Outbox persistence (REM-B-03).
 */
class Orchestrator
{
    private readonly TaskExecutionPlanner $planner;
    private readonly StageOutcomeMapper $mapper;

    public function __construct(
        private PathResolverInterface $pathResolver,
        private ?ToolGatewayInterface $toolGateway = null,
        private ?EvidenceCollectorInterface $evidenceCollector = null,
        ?SkillEngineInterface $skillEngine = null,
        private ?ResearchEngineInterface $researchEngine = null,
        private readonly ?GateCoordinatorInterface $gateCoordinator = null,
        private readonly ?VerificationRunnerInterface $verificationRunner = null,
        private readonly ?AgentExecutorInterface $agentExecutor = null,
        private readonly ?RunStateRepository $runStateRepo = null,
        private readonly ?OutboxResultRecorder $outboxRecorder = null,
        private readonly ?ResultAuditReconcilerInterface $reconciler = null,
        ?TaskExecutionPlanner $planner = null,
        ?StageOutcomeMapper $outcomeMapper = null,
        private readonly ?ExecutionSessionFactory $sessionFactory = null
    ) {
        $skills = $skillEngine ?? new SkillEngine($pathResolver, new AuthorityPolicyValidator($pathResolver, new JsonlAuditLogWriter($pathResolver)));
        $this->planner = $planner ?? new TaskExecutionPlanner($pathResolver, $skills, $researchEngine);
        $this->mapper = $outcomeMapper ?? new StageOutcomeMapper();
    }

    /** @return array<string, mixed> */
    public function planTask(TaskEnvelope $task): array
    {
        return $this->planner->buildPlan($task);
    }

    public function execute(TaskEnvelope $task): ExecutionResult
    {
        $plan = $this->planTask($task);
        $agentId = (string)$plan['agent_id'];
        $runId = (string)($task->metadata['run_id'] ?? ('RUN-' . $task->taskId));
        $sessionId = $this->evidenceCollector?->startSession($plan['task_id'], $agentId, $plan['department_id'], 'cli');
        $this->runStateRepo?->startRun($runId, $task->taskId, $agentId, $task->stage);
        $this->runStateRepo?->transition($runId, StageOutcomeMapper::STATE_INIT, StageOutcomeMapper::STATE_GATE0_PENDING, $task->stage);

        /** @var Gate0ClearanceResult|null $clearance */
        $clearance = $plan['gate_0_clearance'] ?? null;
        if (!empty($plan['gate_0_blocked']) || !($clearance instanceof Gate0ClearanceResult) || !$clearance->isCleared()) {
            $reason = $clearance?->reason ?? 'Gate 0 research clearance failed';
            $violations = $clearance?->violations ?? ['Gate 0 clearance missing or invalid'];
            $this->runStateRepo?->transition($runId, StageOutcomeMapper::STATE_GATE0_PENDING, StageOutcomeMapper::STATE_BLOCKED, $task->stage, $reason);
            $this->recordTerminal('BLOCKED', "Execution halted: Gate 0 blocked ({$reason})", $task->taskId);
            return new ExecutionResult($task->taskId, 'BLOCKED', 2, "Execution blocked: Task {$task->taskId} failed Gate 0 research clearance.\nReason: {$reason}\nViolations: " . implode('; ', $violations), telemetry: ['agent_id' => $agentId, 'run_id' => $runId, 'session_id' => $sessionId, 'gate_0_status' => 'BLOCKED', 'lifecycle_state' => StageOutcomeMapper::STATE_BLOCKED]);
        }

        $this->runStateRepo?->transition($runId, StageOutcomeMapper::STATE_GATE0_PENDING, StageOutcomeMapper::STATE_PLANNING, $task->stage);
        $needsGate4 = $task->stage >= 10 || !empty($task->metadata['requires_gate4']) || !empty($task->metadata['mutating']) || !empty($task->metadata['requires_gate5']);
        $rawToken = $task->gate4Token ?? ($task->metadata['gate4_token'] ?? null);
        $gate4Token = is_string($rawToken) ? trim($rawToken) : null;
        if ($needsGate4 && ($gate4Token === null || $gate4Token === '')) {
            $this->runStateRepo?->transition($runId, StageOutcomeMapper::STATE_PLANNING, StageOutcomeMapper::STATE_AWAITING_GATE4, $task->stage, 'Gate 4 Ed25519 signature required');
            $this->recordTerminal('AWAITING_GATE4', 'Paused awaiting Gate 4 approval', $task->taskId);
            return new ExecutionResult($task->taskId, StageOutcomeMapper::STATE_AWAITING_GATE4, 3, "Execution paused: Task {$task->taskId} halted at Stage {$task->stage} awaiting Gate 4 signature.", telemetry: ['agent_id' => $agentId, 'run_id' => $runId, 'session_id' => $sessionId, 'gate_0_status' => $clearance->status, 'lifecycle_state' => StageOutcomeMapper::STATE_AWAITING_GATE4]);
        }

        if ($this->gateCoordinator === null || $this->verificationRunner === null) {
            $this->runStateRepo?->transition($runId, StageOutcomeMapper::STATE_PLANNING, StageOutcomeMapper::STATE_BLOCKED, $task->stage, 'GateCoordinator and VerificationRunner required');
            $this->recordTerminal('BLOCKED', 'GateCoordinator and VerificationRunner required', $task->taskId);
            return new ExecutionResult($task->taskId, 'BLOCKED', 2, "Execution blocked: Task {$task->taskId} requires GateCoordinator and VerificationRunner.", telemetry: ['agent_id' => $agentId, 'run_id' => $runId, 'session_id' => $sessionId, 'gate_0_status' => $clearance->status, 'lifecycle_state' => StageOutcomeMapper::STATE_BLOCKED]);
        }

        $driver = new VerifiedPipelineDriver($this->gateCoordinator, $this->verificationRunner, $this->mapper, $this->agentExecutor, $this->runStateRepo, $this->outboxRecorder, $this->sessionFactory, $this->evidenceCollector);
        return $driver->run($task, $runId, $agentId, $this->pathResolver->getProjectRootDir(), $clearance, $gate4Token, $sessionId);
    }

    public function resumeInterrupted(string $runId): ExecutionResult
    {
        try {
            $this->reconciler?->recoverAndReconcile($runId);
            $rec = $this->runStateRepo?->findRun($runId);
            if ($rec === null) {
                return new ExecutionResult($runId, 'BLOCKED', 2, "Run '{$runId}' not found.", telemetry: ['run_id' => $runId]);
            }
            if ($rec->status === StageOutcomeMapper::STATE_HARD_LOCK) {
                return new ExecutionResult($rec->taskId, StageOutcomeMapper::STATE_HARD_LOCK, 2, "Run '{$runId}' is in HARD_LOCK.", telemetry: ['run_id' => $runId, 'lifecycle_state' => StageOutcomeMapper::STATE_HARD_LOCK]);
            }
            if (in_array($rec->status, [StageOutcomeMapper::STATE_EXECUTING, StageOutcomeMapper::STATE_VERIFYING], true)) {
                $this->runStateRepo?->transition($runId, $rec->status, StageOutcomeMapper::STATE_INTERRUPTED_CRASH_RECOVERY, $rec->stage, 'Recovered interrupted run');
            }
            return new ExecutionResult($rec->taskId, StageOutcomeMapper::STATE_INTERRUPTED_CRASH_RECOVERY, 3, "Run '{$runId}' transitioned cleanly to INTERRUPTED_CRASH_RECOVERY.", telemetry: ['run_id' => $runId, 'lifecycle_state' => StageOutcomeMapper::STATE_INTERRUPTED_CRASH_RECOVERY]);
        } catch (Throwable $e) {
            return new ExecutionResult($runId, StageOutcomeMapper::STATE_HARD_LOCK, 2, 'Crash recovery HARD_LOCK: ' . $e->getMessage(), telemetry: ['run_id' => $runId, 'lifecycle_state' => StageOutcomeMapper::STATE_HARD_LOCK]);
        }
    }

    private function recordTerminal(string $status, string $summary, string $taskId): void
    {
        if ($this->evidenceCollector === null) {
            return;
        }
        try {
            $this->evidenceCollector->recordEvent('GATE_0_EVALUATED', "rdei://tasks/{$taskId}/gate0", $status === 'BLOCKED' ? 'REJECTED' : $status, ['reason' => $summary]);
            $this->evidenceCollector->endSession($status, $summary);
        } catch (Throwable) {
        }
    }
}
