<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Execution boundary enforcing Constitutional Invariants, Authority, PreWrite, Gate 4, and S1-S4 TOCTOU safety.
 */
interface ToolGatewayInterface
{
    public function readFile(string $path, int $offset = 0, ?int $limit = null, string $agentId = '', string $runId = 'TOOL-READ'): string;

    /** @return array<string, mixed> */
    public function writeFile(
        string $path,
        string $content,
        ?string $gate4Token = null,
        ?string $taskId = null,
        string $agentId = '',
        string $runId = 'TOOL-WRITE'
    ): array;

    /** @return array<string, mixed> */
    public function deleteFile(string $path, ?string $gate4Token = null, string $agentId = '', string $runId = 'TOOL-DELETE'): array;

    /** @return array<string, mixed> */
    public function moveFile(string $srcPath, string $dstPath, ?string $gate4Token = null, string $agentId = '', string $runId = 'TOOL-MOVE'): array;

    /**
     * @param string|array<int, string> $command
     * @return array<string, mixed>
     */
    public function executeShell(
        string|array $command,
        ?string $workingDirectory = null,
        ?string $gate4Token = null,
        string $agentId = '',
        string $runId = 'TOOL-EXEC'
    ): array;

    public function isDangerousCommand(string $command): bool;
}
