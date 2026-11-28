<?php

declare(strict_types=1);

namespace UniversalAgentOS\Mcp;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\McpServerInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;

/**
 * Governed UAOS MCP Server exposing runtime capabilities strictly through Authority PDP, ToolGateway, and Audit (REM-E-02).
 */
class McpServer implements McpServerInterface
{
    /** @var array<string, array{description: string, inputSchema: array<string, mixed>, handler: callable, requiresGate4: bool}> */
    private array $tools = [];

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly ToolGatewayInterface $toolGateway,
        private readonly AuthorityPolicyInterface $authorityPolicy,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly JsonRpcDispatcher $dispatcher = new JsonRpcDispatcher(),
        private readonly string $defaultAgentId = ''
    ) {
        $this->registerCoreTools();
    }

    public function registerTool(
        string $name,
        string $description,
        array $inputSchema,
        callable $handler,
        bool $requiresGate4 = false
    ): void {
        $this->tools[$name] = [
            'description' => $description,
            'inputSchema' => $inputSchema,
            'handler' => $handler,
            'requiresGate4' => $requiresGate4,
        ];
    }

    public function handleJsonRpc(string $rawJson): string
    {
        return $this->dispatcher->dispatch($rawJson, $this->tools, function (string $name, array $args, array $spec): array {
            $agentId = trim((string)($args['agent_id'] ?? $this->defaultAgentId));
            $runId = trim((string)($args['run_id'] ?? ('MCP-SRV-' . $this->pathResolver->getProjectSha256())));
            if ($agentId === '') {
                $this->auditWriter->appendEvent($runId, 'MCP_SERVER_TOOL_DENIED', ['tool' => $name, 'reason' => 'agent_id required']);
                throw new AuthorizationDeniedException("MCP tool '{$name}' requires explicit authorized agent_id.");
            }
            try {
                $this->authorityPolicy->authorizeTool($agentId, "mcp:local:{$name}", $runId);
                if (($spec['requiresGate4'] ?? false) === true && trim((string)($args['gate4_token'] ?? '')) === '') {
                    throw new AuthorizationDeniedException("Gate 4 Clearance Denied: Tool '{$name}' requires valid gate4_token.");
                }
                $result = ($spec['handler'])($args, $agentId, $runId);
                $this->auditWriter->appendEvent($runId, 'MCP_SERVER_TOOL_EXECUTED', ['agent_id' => $agentId, 'tool' => $name]);
                if (isset($result['content'])) {
                    return $result;
                }
                $text = is_string($result) ? $result : (string)json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
                return ['content' => [['type' => 'text', 'text' => $text]], 'isError' => false];
            } catch (\Throwable $e) {
                $this->auditWriter->appendEvent($runId, 'MCP_SERVER_TOOL_DENIED', ['agent_id' => $agentId, 'tool' => $name, 'error' => $e->getMessage()]);
                return ['content' => [['type' => 'text', 'text' => 'Denied: ' . $e->getMessage()]], 'isError' => true];
            }
        });
    }

    public function listenStdio(): void { $this->dispatcher->listenStdio(fn (string $raw): string => $this->handleJsonRpc($raw)); }

    private function registerCoreTools(): void
    {
        $this->registerTool('uaos_read_file', 'Read workspace file cleanly through ToolGateway.', [
            'type' => 'object',
            'properties' => ['path' => ['type' => 'string'], 'agent_id' => ['type' => 'string']],
            'required' => ['path'],
        ], fn (array $args, string $agentId, string $runId): array => [
            'content' => [['type' => 'text', 'text' => $this->toolGateway->readFile(
                (string)($args['path'] ?? ''),
                (int)($args['offset'] ?? 0),
                isset($args['limit']) ? (int)$args['limit'] : null,
                $agentId,
                $runId
            )]],
            'isError' => false,
        ], false);

        $this->registerTool('uaos_write_file', 'Write workspace file through Gate 4 + TOCTOU ToolGateway.', [
            'type' => 'object',
            'properties' => ['path' => ['type' => 'string'], 'content' => ['type' => 'string'], 'gate4_token' => ['type' => 'string']],
            'required' => ['path', 'content', 'gate4_token'],
        ], fn (array $args, string $agentId, string $runId): array => [
            'content' => [['type' => 'text', 'text' => (string)json_encode($this->toolGateway->writeFile(
                (string)($args['path'] ?? ''),
                (string)($args['content'] ?? ''),
                isset($args['gate4_token']) ? (string)$args['gate4_token'] : null,
                isset($args['task_id']) ? (string)$args['task_id'] : null,
                $agentId,
                $runId
            ))]],
            'isError' => false,
        ], true);
    }
}
