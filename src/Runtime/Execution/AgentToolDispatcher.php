<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Execution;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\GovernedMcpProxyInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;

/**
 * Filters exposed tool schemas by Authority PDP and routes tool calls strictly through governed gateways (REM-B-02).
 */
final class AgentToolDispatcher
{
    private const CORE_TOOLS = [
        ['name' => 'read_file', 'action' => 'read_file', 'desc' => 'Read workspace file within security containment.', 'params' => ['path' => ['type' => 'string']]],
        ['name' => 'write_file', 'action' => 'write_file', 'desc' => 'Write file cleanly with TOCTOU & Gate 4 protection.', 'params' => ['path' => ['type' => 'string'], 'content' => ['type' => 'string']]],
        ['name' => 'execute_command', 'action' => 'execute_command', 'desc' => 'Execute allowlisted CLI command without shell.', 'params' => ['command' => ['type' => 'string'], 'working_directory' => ['type' => 'string']]],
    ];

    public function __construct(
        private readonly AuthorityPolicyInterface $authorityPolicy,
        private readonly ToolGatewayInterface $toolGateway,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly ?GovernedMcpProxyInterface $mcpProxy = null
    ) {
    }

    /** @param array<int, array<string, mixed>> $extraMcpTools @return array<int, array<string, mixed>> */
    public function getAuthorizedToolSchemas(string $agentId, string $runId, array $extraMcpTools = []): array
    {
        $schemas = [];
        foreach (self::CORE_TOOLS as $t) {
            if ($this->authorityPolicy->evaluate($agentId, $t['action'], ['schema_filter' => true], $runId)->allowed) {
                $schemas[] = ['type' => 'function', 'function' => ['name' => $t['name'], 'description' => $t['desc'], 'parameters' => ['type' => 'object', 'properties' => $t['params']]]];
            }
        }
        if ($this->mcpProxy !== null && $this->authorityPolicy->evaluate($agentId, 'invoke_mcp', ['schema_filter' => true], $runId)->allowed) {
            foreach ($extraMcpTools as $mt) {
                $schemas[] = $mt;
            }
        }
        return $schemas;
    }

    /** @param array<string, mixed> $call @return array<string, mixed> */
    public function dispatch(array $call, string $agentId, string $runId, ?string $gate4Token = null): array
    {
        $name = (string)($call['name'] ?? '');
        $args = (array)($call['arguments'] ?? []);
        $token = isset($args['gate4_token']) ? (string)$args['gate4_token'] : $gate4Token;
        $this->authorityPolicy->authorizeTool($agentId, $name, $runId);

        if (str_starts_with($name, 'mcp:')) {
            if ($this->mcpProxy === null) {
                throw new AuthorizationDeniedException("GovernedMcpProxy not attached for '{$name}'.");
            }
            $parts = explode(':', substr($name, 4), 2);
            $out = $this->mcpProxy->invokeTool($parts[0] ?? '', $parts[1] ?? '', $args, $agentId, $runId, $token);
        } else {
            $out = match ($name) {
                'read_file' => ['content' => $this->toolGateway->readFile((string)($args['path'] ?? ''), (int)($args['offset'] ?? 0), isset($args['limit']) ? (int)$args['limit'] : null, $agentId, $runId)],
                'write_file' => $this->toolGateway->writeFile((string)($args['path'] ?? ''), (string)($args['content'] ?? ''), $token, isset($args['task_id']) ? (string)$args['task_id'] : null, $agentId, $runId),
                'delete_file' => $this->toolGateway->deleteFile((string)($args['path'] ?? ''), $token, $agentId, $runId),
                'move_file' => $this->toolGateway->moveFile((string)($args['src'] ?? ''), (string)($args['dst'] ?? ''), $token, $agentId, $runId),
                'execute_command', 'execute_shell' => $this->toolGateway->executeShell((string)($args['command'] ?? ''), isset($args['working_directory']) ? (string)$args['working_directory'] : null, $token, $agentId, $runId),
                default => throw new AuthorizationDeniedException("Unknown or unauthorized tool call '{$name}'."),
            };
        }
        $this->auditWriter->appendEvent($runId, 'AGENT_TOOL_DISPATCHED', ['agent_id' => $agentId, 'tool' => $name]);
        return $out;
    }
}
