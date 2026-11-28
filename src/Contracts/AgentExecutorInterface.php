<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\Runtime\ExecutionResult;
use UniversalAgentOS\Runtime\TaskEnvelope;

/**
 * Bounded turn-loop executor binding validated agents, LLMs, tools, and MCP proxies (REM-B-02).
 */
interface AgentExecutorInterface
{
    public function executeTurnLoop(
        TaskEnvelope $envelope,
        ExecutionSessionInterface $session,
        ?string $gate4Token = null
    ): ExecutionResult;
}
