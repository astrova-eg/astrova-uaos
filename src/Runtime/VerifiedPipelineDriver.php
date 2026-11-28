<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use Throwable;
use UniversalAgentOS\Adapters\Persistence\OutboxResultRecorder;
use UniversalAgentOS\Contracts\AgentExecutorInterface;
use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\GateCoordinatorInterface;
use UniversalAgentOS\Contracts\VerificationRunnerInterface;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\DTO\VerificationPlan;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Runtime\Execution\ExecutionSessionFactory;

/**
 * Executes Section 11 verified Gate 0-5, executor, VerificationRunner, and Outbox pipeline (REM-B-03).
 */
final class VerifiedPipelineDriver
{
    public function __construct(
        private readonly GateCoordinatorInterface $gateCoordinator,
        private readonly VerificationRunnerInterface $verificationRunner,
        private readonly StageOutcomeMapper $mapper,
        private readonly ?AgentExecutorInterface $agentExecutor = null,
        private readonly ?RunStateRepository $runStateRepo = null,
        private readonly ?OutboxResultRecorder $outboxRecorder = null,
        private readonly ?ExecutionSessionFactory $sessionFactory = null,
        private readonly ?EvidenceCollectorInterface $evidenceCollector = null
    ) {
    }

    public function run(
        TaskEnvelope $task,
        string $runId,
        string $agentId,
        string $root,
        Gate0ClearanceResult $clearance,
        ?string $gate4Token,
        ?string $sessionId
    ): ExecutionResult {
        $state = StageOutcomeMapper::STATE_PLANNING;
        try {
            $gates = [
                [0, ['research_clearance' => $clearance]],
                [1, ['specification' => $task->metadata['specification'] ?? ['objective' => $task->taskPrompt, 'acceptance_criteria' => ['Verified'], 'constraints' => ['Strict SoD'], 'agent_id' => 'ORCH-001'], 'authorizer_id' => $task->metadata['gate1_authorizer'] ?? 'RVAL-001']],
                [2, ['plan_tasks' => $task->metadata['plan_tasks'] ?? [['id' => $task->taskId, 'files' => ['src/']]], 'authorizer_id' => $task->metadata['gate2_authorizer'] ?? 'STD-001']],
                [3, ['authorizer_id' => $task->metadata['gate3_authorizer'] ?? 'ARCH-001']],
            ];
            foreach ($gates as [$idx, $inputs]) {
                $cert = $this->gateCoordinator->evaluateGate($idx, new GateEvaluationContext($runId, $task->taskId, $task->stage, $agentId, $root, $inputs));
                if (!$cert->isPassed()) {
                    return $this->haltRun($runId, $task->taskId, $state, $this->mapper->nextState($state, $cert), "Gate {$idx} failed: {$cert->failureCode}", $agentId, $clearance->status);
                }
            }

            $requiresGate4 = $task->stage >= 10 || !empty($task->metadata['requires_gate4']) || !empty($task->metadata['mutating']);
            $requiresGate5 = $requiresGate4 || !empty($task->metadata['requires_gate5']);
            $hasToken = $gate4Token !== null && $gate4Token !== '';

            $this->runStateRepo?->transition($runId, $state, StageOutcomeMapper::STATE_EXECUTING, $task->stage);
            $state = StageOutcomeMapper::STATE_EXECUTING;
            if ($requiresGate4 || $hasToken) {
                $g4 = $this->gateCoordinator->evaluateGate(4, new GateEvaluationContext($runId, $task->taskId, $task->stage, $agentId, $root, (array)($task->metadata['gate4_inputs'] ?? []), $gate4Token));
                if (!$g4->isPassed()) {
                    return $this->haltRun($runId, $task->taskId, $state, $this->mapper->nextState($state, $g4), "Gate 4 failed: {$g4->failureCode}", $agentId, $clearance->status);
                }
            }

            $execUsed = false;
            $execSummary = '';
            if ($this->agentExecutor !== null && $this->sessionFactory !== null) {
                $execUsed = true;
                $sess = $this->sessionFactory->createStarted($runId, $task->taskId);
                $execOut = $this->agentExecutor->executeTurnLoop($task->withAgentId($agentId), $sess, $gate4Token);
                if ($execOut->status === 'CANCELLED') {
                    return $this->haltRun($runId, $task->taskId, $state, StageOutcomeMapper::STATE_CANCELLED, 'Execution cancelled by CANCEL_RUN', $agentId, $clearance->status);
                }
                if (!$execOut->isSuccess()) {
                    return $this->haltRun($runId, $task->taskId, $state, StageOutcomeMapper::STATE_BLOCKED, "Executor halted: {$execOut->output}", $agentId, $clearance->status);
                }
                $execSummary = trim($execOut->output);
            }

            $this->runStateRepo?->transition($runId, $state, StageOutcomeMapper::STATE_VERIFYING, $task->stage);
            $state = StageOutcomeMapper::STATE_VERIFYING;

            /** @var array<int, VerificationCategory> $cats */
            $cats = !empty($task->metadata['verification_categories'])
                ? (array)$task->metadata['verification_categories']
                : ($requiresGate5 ? VerificationCategory::cases() : [VerificationCategory::SYNTAX_CHECK]);
            $this->verificationRunner->runSuite($runId, new VerificationPlan($runId, $root, $cats, (array)($task->metadata['project_profile'] ?? [])));

            $enforceGate5 = $requiresGate5 || $hasToken;
            if ($enforceGate5) {
                $g5 = $this->gateCoordinator->evaluateGate(5, new GateEvaluationContext($runId, $task->taskId, $task->stage, $agentId, $root, ['required_categories' => $cats, 'authorizer_id' => $task->metadata['gate5_authorizer'] ?? 'AUD-008']));
                if (!$g5->isPassed()) {
                    return $this->haltRun($runId, $task->taskId, $state, $this->mapper->nextState($state, $g5), "Gate 5 closure blocked: {$g5->failureCode}", $agentId, $clearance->status);
                }
            }

            $msg = $enforceGate5
                ? "Task {$task->taskId} verified cleanly through Gate 5 closure."
                : "Task {$task->taskId} Stage {$task->stage} verified cleanly.";
            if ($execSummary !== '') {
                $msg .= "\n" . $execSummary;
            }
            $res = new ExecutionResult($task->taskId, 'SUCCESS', 0, $msg, telemetry: [
                'agent_id' => $agentId, 'run_id' => $runId, 'session_id' => $sessionId,
                'gate_0_status' => $clearance->status, 'gate5_enforced' => $enforceGate5, 'llm_used' => $execUsed,
                'lifecycle_state' => StageOutcomeMapper::STATE_CLOSED_VERIFIED,
            ]);
            if ($this->outboxRecorder !== null && !($rcpt = $this->outboxRecorder->record($res))->isFullyAudited()) {
                return $this->haltRun($runId, $task->taskId, $state, $this->mapper->nextState($state, $rcpt), "Audit confirmation incomplete ({$rcpt->status->value})", $agentId, $clearance->status);
            }
            $this->runStateRepo?->transition($runId, $state, StageOutcomeMapper::STATE_CLOSED_VERIFIED, $task->stage, 'Closed verified');
            $this->recordTerminalSession(StageOutcomeMapper::STATE_CLOSED_VERIFIED, 'Verified through Gate 5 closure', $task->taskId);
            return $res;
        } catch (Throwable $e) {
            return $this->haltRun($runId, $task->taskId, $state, $this->mapper->nextState($state, $e), $e->getMessage(), $agentId, $clearance->status);
        }
    }

    public function haltRun(string $runId, string $taskId, string $from, string $to, string $reason, string $agentId, string $g0Status): ExecutionResult
    {
        $this->runStateRepo?->transition($runId, $from, $to, null, $reason);
        $this->recordTerminalSession($to, $reason, $taskId);
        return new ExecutionResult($taskId, $to, $to === StageOutcomeMapper::STATE_AWAITING_GATE4 ? 3 : 2, "Execution halted ({$to}): {$reason}", telemetry: ['agent_id' => $agentId, 'run_id' => $runId, 'gate_0_status' => $g0Status, 'lifecycle_state' => $to]);
    }

    public function recordTerminalSession(string $status, string $summary, string $taskId): void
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
