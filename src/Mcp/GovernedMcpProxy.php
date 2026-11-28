<?php

declare(strict_types=1);

namespace UniversalAgentOS\Mcp;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\GovernedMcpProxyInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\Contracts\PreWriteContentGuardInterface;
use UniversalAgentOS\DTO\PathPolicyClass;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Security\Gate4Request;

/**
 * Fail-closed governance proxy wrapping external MCP tool discovery and invocation (REM-E-02).
 */
final class GovernedMcpProxy implements GovernedMcpProxyInterface
{
    private const PATH_ARG_KEYS = [
        'path', 'file', 'file_path', 'filepath', 'filename', 'target', 'src', 'source',
        'dst', 'dest', 'destination', 'dir', 'directory', 'root', 'output_path',
    ];

    public function __construct(
        private readonly McpServerRegistry $registry,
        private readonly AuthorityPolicyInterface $authorityPolicy,
        private readonly PathValidatorInterface $pathValidator,
        private readonly PreWriteContentGuardInterface $preWriteGuard,
        private readonly Gate4VerifierInterface $gate4Verifier,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly PathResolverInterface $pathResolver
    ) {
    }

    /** @param array<string, mixed> $arguments @return array<string, mixed> */
    public function invokeTool(
        string $serverId,
        string $toolName,
        array $arguments,
        string $agentId,
        string $runId,
        ?string $gate4Token = null
    ): array {
        $cfg = $this->registry->getServerConfig($serverId);
        if (!$this->registry->isToolAllowed($serverId, $toolName)) {
            $this->auditWriter->appendEvent($runId, 'MCP_PROXY_TOOL_DENIED', ['agent_id' => $agentId, 'server_id' => $serverId, 'tool' => $toolName]);
            throw new AuthorizationDeniedException("MCP tool '{$toolName}' not allowlisted on server '{$serverId}'.");
        }
        $this->authorityPolicy->authorizeTool($agentId, "mcp:{$serverId}:{$toolName}", $runId);
        if ($this->isMutatingCall($cfg, $toolName)) {
            $this->authorityPolicy->authorize($agentId, 'write_file', ['server_id' => $serverId, 'tool' => $toolName], $runId);
        }
        try {
            $this->assertSafeArguments($serverId, $toolName, $arguments);
            $this->verifyGate4IfRequired($cfg, $serverId, $toolName, $arguments, $runId, $gate4Token);
        } catch (\Throwable $e) {
            $this->auditWriter->appendEvent($runId, 'MCP_PROXY_ARGUMENT_DENIED', ['agent_id' => $agentId, 'server_id' => $serverId, 'tool' => $toolName, 'reason' => $e->getMessage()]);
            throw $e;
        }
        $client = $this->registry->getClient($serverId);
        if (!$client->isConnected()) {
            $client->connect();
        }
        $result = $client->callTool($toolName, $arguments);
        $this->auditWriter->appendEvent($runId, 'MCP_PROXY_TOOL_EXECUTED', ['agent_id' => $agentId, 'server_id' => $serverId, 'tool' => $toolName]);
        return $result;
    }

    /** @return array<int, array<string, mixed>> */
    public function listAllowedTools(string $serverId, string $agentId, string $runId): array
    {
        $this->registry->getServerConfig($serverId);
        $this->authorityPolicy->authorizeTool($agentId, "mcp:{$serverId}:list", $runId);
        $client = $this->registry->getClient($serverId);
        if (!$client->isConnected()) {
            $client->connect();
        }
        $tools = $client->discoverTools();
        $filtered = array_values(array_filter($tools, fn (array $t): bool => $this->registry->isToolAllowed($serverId, (string)($t['name'] ?? ''))));
        $this->auditWriter->appendEvent($runId, 'MCP_PROXY_TOOLS_LISTED', ['agent_id' => $agentId, 'server_id' => $serverId, 'count' => count($filtered)]);
        return $filtered;
    }

    /** @param array<string, mixed> $args */
    private function assertSafeArguments(string $serverId, string $toolName, array $args, string $prefix = ''): void
    {
        foreach ($args as $k => $v) {
            $keyStr = strtolower((string)$k);
            $fullKey = $prefix === '' ? $keyStr : "{$prefix}.{$keyStr}";
            if (is_array($v)) {
                $this->assertSafeArguments($serverId, $toolName, $v, $fullKey);
                continue;
            }
            if (!is_string($v)) {
                continue;
            }
            if (str_contains($v, "\0") || preg_match('/(^|[\/\\\\])\.\.([\/\\\\]|$)/', $v) === 1) {
                throw new GovernanceViolationException("MCP argument '{$fullKey}' contains forbidden path traversal or NUL bytes.");
            }
            if (in_array($keyStr, self::PATH_ARG_KEYS, true) || preg_match('/^(file:\/\/|[A-Za-z]:[\/\\\\]|\/)/', $v) === 1) {
                $checkPath = str_starts_with(strtolower($v), 'file://') ? substr($v, 7) : $v;
                $canonical = $this->pathValidator->validatePath($checkPath, false);
                if ($this->pathValidator->classifyPolicyTier($canonical) === PathPolicyClass::ABSOLUTE_DENY) {
                    throw new GovernanceViolationException("ABSOLUTE_PATH_DENIED in MCP argument '{$fullKey}'.");
                }
            }
            $this->preWriteGuard->assertSafeContent("mcp/{$serverId}/{$toolName}/{$fullKey}", $v);
        }
    }

    /** @param array<string, mixed> $cfg */
    private function isMutatingCall(array $cfg, string $toolName): bool
    {
        return ($cfg['requires_gate4'] ?? false) === true
            || in_array($toolName, (array)($cfg['gate4_tools'] ?? []), true)
            || preg_match('/^(write|edit|delete|remove|move|exec|run|deploy|create|update|put|post|patch|uaos_write_)/i', $toolName) === 1;
    }

    /** @param array<string, mixed> $cfg @param array<string, mixed> $arguments */
    private function verifyGate4IfRequired(array $cfg, string $serverId, string $toolName, array $arguments, string $runId, ?string $token): void
    {
        if (!$this->isMutatingCall($cfg, $toolName) && ($token === null || trim($token) === '')) {
            return;
        }
        if ($token === null || trim($token) === '') {
            throw new GovernanceViolationException("MCP tool '{$serverId}.{$toolName}' requires valid Gate 4 clearance token.");
        }
        $root = $this->pathResolver->getProjectRootDir();
        $op = (string)($cfg['gate4_operation'] ?? 'COMMAND_MUTATE');
        $taskId = (string)($arguments['task_id'] ?? $runId);
        $this->gate4Verifier->verifyToken($token, new Gate4Request(basename($root), $root, $taskId, 10, 10, $op, [$root]));
    }
}
