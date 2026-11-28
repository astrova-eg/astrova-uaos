<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Execution;

use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\LlmBudgetPolicy;
use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\Exceptions\LlmBudgetExceededException;

/**
 * Enforces request, turn, session, and project daily token/micro-USD ceilings pre-dispatch (REM-B-02).
 */
final class LlmUsageBudgetGuard
{
    public function __construct(private readonly TaskRunRepositoryInterface $taskRuns)
    {
    }

    public function assertAllowed(string $sessionId, int $nextTurnNumber, LlmRequest $request, LlmBudgetPolicy $policy): void
    {
        if ($nextTurnNumber > $policy->maxTurnsPerRun) {
            throw new LlmBudgetExceededException("Turn budget exceeded ({$nextTurnNumber} > {$policy->maxTurnsPerRun}).");
        }
        if ($request->maxOutputTokens > $policy->maxOutputTokensPerRequest) {
            throw new LlmBudgetExceededException("Per-request output token limit exceeded ({$request->maxOutputTokens} > {$policy->maxOutputTokensPerRequest}).");
        }
        $estIn = max(1, (int)ceil(strlen((string)json_encode($request->messages)) / 4));
        if ($estIn > $policy->maxInputTokensPerRequest) {
            throw new LlmBudgetExceededException("Per-request input token estimate exceeded ({$estIn} > {$policy->maxInputTokensPerRequest}).");
        }
        $usage = $this->taskRuns->getSessionLlmUsage($sessionId);
        if (($usage['requests'] + 1) > $policy->maxRequestsPerSession) {
            throw new LlmBudgetExceededException("Session request limit exceeded ({$usage['requests']} >= {$policy->maxRequestsPerSession}).");
        }
        $totTok = $usage['input_tokens'] + $usage['output_tokens'] + $estIn;
        if ($totTok > $policy->maxTokensPerSession) {
            throw new LlmBudgetExceededException("Session token ceiling exceeded ({$totTok} > {$policy->maxTokensPerSession}).");
        }
        if ($usage['cost_microusd'] >= $policy->maxSessionCostMicroUsd) {
            throw new LlmBudgetExceededException("Session cost ceiling exceeded ({$usage['cost_microusd']} >= {$policy->maxSessionCostMicroUsd} micro-USD).");
        }
        $daily = $this->taskRuns->getDailyProjectCostMicroUsd(gmdate('Y-m-d'));
        if ($daily >= $policy->maxDailyProjectCostMicroUsd) {
            throw new LlmBudgetExceededException("Daily project cost ceiling exceeded ({$daily} >= {$policy->maxDailyProjectCostMicroUsd} micro-USD).");
        }
    }
}
