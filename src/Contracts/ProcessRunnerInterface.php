<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\ProcessExecutionResult;
use UniversalAgentOS\DTO\ValidatedCommand;

/**
 * Isolated non-shell child process runner with scrubbed environment and process-tree timeout enforcement.
 */
interface ProcessRunnerInterface
{
    /**
     * Executes a pre-validated command via direct argv[] spawning with zero shell interpolation.
     */
    public function run(
        ValidatedCommand $command,
        int $timeoutMs = 30000,
        ?string $taskId = null
    ): ProcessExecutionResult;

    /**
     * Terminates all active process trees associated with a task ID (cancellation/timeout cleanup).
     */
    public function terminateTaskProcesses(string $taskId): int;
}
