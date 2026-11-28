<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\AuthorityDecision;

/**
 * Single authoritative default-deny Policy Decision Point enforcing agent permissions (REM-C-01).
 */
interface AuthorityPolicyInterface
{
    /**
     * @param array<string, mixed> $context
     * @throws \UniversalAgentOS\Exceptions\AuthorizationDeniedException
     */
    public function authorize(string $agentId, string $action, array $context, string $runId): AuthorityDecision;

    public function authorizeTool(string $agentId, string $toolName, string $runId): AuthorityDecision;

    public function authorizePath(string $agentId, string $relativePath, string $mode, string $runId): AuthorityDecision;

    public function authorizeCommand(string $agentId, string $executable, string $runId): AuthorityDecision;

    public function authorizeSkill(string $agentId, string $skillId, string $runId): AuthorityDecision;

    public function authorizeGateAction(string $agentId, int $gateIndex, string $runId): AuthorityDecision;
}
