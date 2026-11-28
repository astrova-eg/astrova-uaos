<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Gateway;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\CommandPolicyInterface;
use UniversalAgentOS\Contracts\ProcessRunnerInterface;

/**
 * Executes allowlisted non-shell commands strictly through CommandPolicyInterface and ProcessRunnerInterface (REM-E-04).
 */
final class ShellToolHandler
{
    public function __construct(
        private readonly CommandPolicyInterface $commandPolicy,
        private readonly ProcessRunnerInterface $processRunner,
        private readonly AuditLogWriterInterface $auditWriter
    ) {
    }

    /**
     * @param string|array<int, string> $command
     * @return array<string, mixed>
     */
    public function executeShell(string|array $command, string $cwd, ?string $gate4Token, string $agentId, string $runId, int $timeoutMs = 30000): array
    {
        $validated = $this->commandPolicy->evaluate($command, $cwd, $agentId, $runId, $gate4Token);
        $exec = $this->processRunner->run($validated, $timeoutMs, $runId);
        $cmdLabel = is_array($command) ? implode(' ', $command) : $command;
        $this->auditWriter->appendEvent($runId, 'SHELL_TOOL_EXECUTED', [
            'agent_id' => $agentId, 'rule_id' => $validated->ruleId, 'exit_code' => $exec->exitCode, 'timed_out' => $exec->timedOut,
        ]);
        return [
            'command' => $cmdLabel,
            'exit_code' => $exec->exitCode,
            'stdout' => $exec->stdout,
            'stderr' => $exec->stderr,
            'execution_time_seconds' => $exec->durationMs / 1000.0,
            'timed_out' => $exec->timedOut,
            'pid' => $exec->pid,
        ];
    }
}
