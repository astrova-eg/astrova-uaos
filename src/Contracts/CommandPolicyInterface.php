<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\ValidatedCommand;

/**
 * Declarative non-shell command tokenizer, allowlist policy, and Gate 4 COMMAND_MUTATE evaluator.
 */
interface CommandPolicyInterface
{
    /**
     * @param string|array<int, string> $command
     * @throws \UniversalAgentOS\Exceptions\GovernanceViolationException
     * @throws \UniversalAgentOS\Exceptions\AuthorizationDeniedException
     * @throws \UniversalAgentOS\Exceptions\Gate4VerificationException
     */
    public function evaluate(
        string|array $command,
        string $workingDirectory,
        string $agentId,
        string $runId,
        ?string $gate4TokenJson = null
    ): ValidatedCommand;
}
