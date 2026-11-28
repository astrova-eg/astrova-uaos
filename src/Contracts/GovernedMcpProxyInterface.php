<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Governed mediation proxy enforcing PDP, PathValidator, PreWriteContentGuard, Gate 4, and audit over MCP calls.
 */
interface GovernedMcpProxyInterface
{
    /**
     * @param array<string, mixed> $arguments
     * @return array<string, mixed>
     */
    public function invokeTool(
        string $serverId,
        string $toolName,
        array $arguments,
        string $agentId,
        string $runId,
        ?string $gate4Token = null
    ): array;

    /**
     * @return array<int, array<string, mixed>>
     */
    public function listAllowedTools(string $serverId, string $agentId, string $runId): array;
}
