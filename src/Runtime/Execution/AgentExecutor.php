<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Execution;

use UniversalAgentOS\Contracts\Adapters\AgentContextLoaderInterface;
use UniversalAgentOS\Contracts\AgentExecutorInterface;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\ExecutionSessionInterface;
use UniversalAgentOS\Contracts\LlmProviderInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\DTO\TaskRunRecord;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\LlmBudgetExceededException;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Runtime\ExecutionResult;
use UniversalAgentOS\Runtime\PromptBuilder;
use UniversalAgentOS\Runtime\TaskEnvelope;

/**
 * Bounded multi-turn execution engine binding canonical identity, PDP tools, budgets, and CANCEL_RUN (REM-B-02).
 */
final class AgentExecutor implements AgentExecutorInterface
{
    public function __construct(
        private readonly LlmProviderInterface $llmProvider,
        private readonly AgentContextLoaderInterface $contextLoader,
        private readonly AgentToolDispatcher $toolDispatcher,
        private readonly TaskRunRepositoryInterface $taskRuns,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly PromptBuilder $promptBuilder,
        private readonly AgentRoleIndex $agentIndex,
        private readonly LlmEndpointConfig $endpointConfig,
        private readonly int $contextCharBudget = 45000
    ) {
    }

    public function executeTurnLoop(TaskEnvelope $envelope, ExecutionSessionInterface $session, ?string $gate4Token = null): ExecutionResult
    {
        $agentId = trim((string)($envelope->agentId ?? ''));
        $runId = $session->getRunId() !== '' ? $session->getRunId() : $envelope->taskId;
        if ($agentId === '' || strtoupper($agentId) === 'A01') {
            $this->auditWriter->appendEvent($runId, 'EXECUTOR_IDENTITY_DENIED', ['agent_id' => $agentId]);
            throw new AuthorizationDeniedException("Invalid or legacy 'A01' agent identity denied before LLM invocation.");
        }
        $this->agentIndex->requireAgent($agentId);

        $ctx = $this->contextLoader->loadContext($envelope);
        $skillMap = [];
        foreach ($ctx->allowedSkills as $id => $item) {
            $skillMap[is_array($item) ? (string)($item['id'] ?? $id) : (string)$id] = is_array($item) ? (string)($item['content'] ?? '') : (string)$item;
        }
        $sysPrompt = mb_substr($this->promptBuilder->buildPrompt($ctx->agentSpecMarkdown, $ctx->departmentCharterMarkdown, $envelope, $ctx->projectProfile, $skillMap), 0, $this->contextCharBudget);
        $pipelineManaged = $this->taskRuns->findRun($runId)?->status === 'EXECUTING';
        if (!$pipelineManaged) {
            $this->taskRuns->saveRun(new TaskRunRecord($runId, $envelope->taskId, $agentId, 'RUNNING', $envelope->stage, 'PENDING', null, gmdate('Y-m-d\TH:i:s\Z'), gmdate('Y-m-d\TH:i:s\Z')));
        }

        $tools = $this->toolDispatcher->getAuthorizedToolSchemas($agentId, $runId);
        $messages = [['role' => 'system', 'content' => $sysPrompt], ['role' => 'user', 'content' => $envelope->taskPrompt]];
        $modelId = (string)array_key_first($this->endpointConfig->allowedModels);
        $artifacts = [];

        while (true) {
            if ($session->isCancellationRequested()) {
                return $this->finishCancelled($runId, $envelope, $session, $artifacts, $pipelineManaged);
            }
            $turn = $session->incrementTurn();
            $req = new LlmRequest($runId, $session->getSessionId(), $agentId, $this->endpointConfig->driver, $modelId, $messages, $tools);
            try {
                $session->assertWithinBudget($req);
            } catch (LlmBudgetExceededException $e) {
                if (!$pipelineManaged) {
                    $this->taskRuns->transitionRunStatus($runId, 'RUNNING', 'BLOCKED', $envelope->stage, $e->getMessage());
                }
                $this->auditWriter->appendEvent($runId, 'LLM_BUDGET_EXCEEDED', ['turn' => $turn, 'error' => $e->getMessage()]);
                throw $e;
            }

            $resp = $this->llmProvider->complete($req);
            $session->recordUsage($resp);
            if ($resp->toolCalls === []) {
                if (!$pipelineManaged) {
                    $this->taskRuns->transitionRunStatus($runId, 'RUNNING', 'COMPLETED', $envelope->stage, 'Completed in ' . $turn . ' turn(s)');
                }
                $usage = $this->taskRuns->getSessionLlmUsage($session->getSessionId());
                $this->auditWriter->appendEvent($runId, 'AGENT_EXECUTION_COMPLETED', ['turns' => $turn, 'usage' => $usage]);
                return new ExecutionResult($envelope->taskId, 'SUCCESS', 0, $resp->content, array_values(array_unique($artifacts)), ['turns' => $turn, 'usage' => $usage]);
            }

            $messages[] = ['role' => 'assistant', 'content' => $resp->content, 'tool_calls' => $resp->toolCalls];
            foreach ($resp->toolCalls as $tc) {
                $res = $this->toolDispatcher->dispatch($tc, $agentId, $runId, $gate4Token ?? $envelope->gate4Token);
                if (isset($res['path']) && is_string($res['path'])) { $artifacts[] = $res['path']; }
                $messages[] = ['role' => 'tool', 'tool_call_id' => (string)($tc['id'] ?? ''), 'content' => (string)json_encode($res, JSON_UNESCAPED_SLASHES)];
            }
        }
    }

    /** @param array<int, string> $artifacts */
    private function finishCancelled(string $runId, TaskEnvelope $env, ExecutionSessionInterface $session, array $artifacts, bool $pipelineManaged = false): ExecutionResult
    {
        $session->markCancelled('CANCEL_RUN triggered');
        if (!$pipelineManaged) {
            $this->taskRuns->transitionRunStatus($runId, 'RUNNING', 'CANCELLED', $env->stage, 'Cancelled by CANCEL_RUN');
        }
        return new ExecutionResult($env->taskId, 'CANCELLED', 130, '', $artifacts, ['turns' => $session->getTurnCount()], 'Execution cancelled cleanly by CANCEL_RUN.');
    }
}
