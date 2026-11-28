<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\LlmBudgetPolicy;
use UniversalAgentOS\DTO\LlmRequest;
use UniversalAgentOS\DTO\LlmResponse;

/**
 * Per-run execution session tracking turn quotas, token/cost ceilings, and cooperative abort state.
 */
interface ExecutionSessionInterface
{
    public function beginSession(string $runId, string $taskId, ?LlmBudgetPolicy $policy = null): string;

    /**
     * @throws \UniversalAgentOS\Exceptions\LlmBudgetExceededException
     * @throws \UniversalAgentOS\Exceptions\ExecutionSessionException
     */
    public function assertWithinBudget(LlmRequest $request): void;

    public function recordUsage(LlmResponse $response): void;

    public function requestAbort(string $taskId, string $mode, string $reason): void;

    public function isCancellationRequested(): bool;

    public function markCancelled(string $reason): void;

    public function getSessionId(): string;

    public function getRunId(): string;

    public function getTurnCount(): int;

    public function incrementTurn(): int;
}
