<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\CommandPolicyInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\Contracts\PreWriteContentGuardInterface;
use UniversalAgentOS\Contracts\ProcessRunnerInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Security\Command\CommandPolicyValidator;
use UniversalAgentOS\Security\Gateway\FileToolHandler;
use UniversalAgentOS\Security\Gateway\ShellToolHandler;
use UniversalAgentOS\Security\Gateway\ToctouCommitGuard;

/**
 * Mandatory non-null tool execution coordinator routing file and command operations safely (REM-E-04).
 */
class ToolGateway implements ToolGatewayInterface
{
    private FileToolHandler $fileHandler;
    private ShellToolHandler $shellHandler;
    private CommandPolicyInterface $commandPolicy;
    private PathResolverInterface $pathResolver;

    public function __construct(
        PathResolverInterface $pathResolver,
        PathValidatorInterface $pathValidator,
        Win32FsGuardInterface $fsGuard,
        Gate4VerifierInterface $gate4Verifier,
        AuthorityPolicyInterface $authorityPolicy,
        CommandPolicyInterface $commandPolicy,
        ProcessRunnerInterface $processRunner,
        PreWriteContentGuardInterface $preWriteGuard,
        ToctouCommitGuard $toctouGuard,
        AuditLogWriterInterface $auditWriter
    ) {
        $this->pathResolver = $pathResolver;
        $this->commandPolicy = $commandPolicy;
        $this->fileHandler = new FileToolHandler($pathResolver, $pathValidator, $authorityPolicy, $preWriteGuard, $gate4Verifier, $toctouGuard, $auditWriter);
        $this->shellHandler = new ShellToolHandler($commandPolicy, $processRunner, $auditWriter);
    }

    public function readFile(string $path, int $offset = 0, ?int $limit = null, string $agentId = '', string $runId = 'TOOL-READ'): string
    {
        return $this->fileHandler->readFile($path, $offset, $limit, $agentId, $runId);
    }

    public function writeFile(string $path, string $content, ?string $gate4Token = null, ?string $taskId = null, string $agentId = '', string $runId = 'TOOL-WRITE'): array
    {
        return $this->fileHandler->writeFile($path, $content, $gate4Token, $taskId, $agentId, $runId);
    }

    public function deleteFile(string $path, ?string $gate4Token = null, string $agentId = '', string $runId = 'TOOL-DELETE'): array
    {
        return $this->fileHandler->deleteFile($path, $gate4Token, $agentId, $runId);
    }

    public function moveFile(string $srcPath, string $dstPath, ?string $gate4Token = null, string $agentId = '', string $runId = 'TOOL-MOVE'): array
    {
        return $this->fileHandler->moveFile($srcPath, $dstPath, $gate4Token, $agentId, $runId);
    }

    public function executeShell(string|array $command, ?string $workingDirectory = null, ?string $gate4Token = null, string $agentId = '', string $runId = 'TOOL-EXEC'): array
    {
        $cwd = $workingDirectory ?? $this->pathResolver->getProjectRootDir();
        return $this->shellHandler->executeShell($command, $cwd, $gate4Token, $agentId, $runId);
    }

    public function isDangerousCommand(string $command): bool
    {
        return $this->commandPolicy instanceof CommandPolicyValidator ? $this->commandPolicy->isDangerous($command) : false;
    }

    /** @return array<int, string> */
    public function tokenizeCommand(string $cmd): array
    {
        return $this->commandPolicy instanceof CommandPolicyValidator ? $this->commandPolicy->tokenize($cmd) : [$cmd];
    }
}
