<?php

declare(strict_types=1);

namespace UniversalAgentOS\Mcp;

/**
 * Pure JSON-RPC 2.0 protocol parser, method router, and STDIO loop dispatcher (REM-E-02).
 */
final class JsonRpcDispatcher
{
    /**
     * @param array<string, array{description: string, inputSchema: array<string, mixed>, handler: callable, requiresGate4: bool}> $tools
     * @param callable(string, array<string, mixed>, array<string, mixed>):array<string, mixed> $onToolCall
     */
    public function dispatch(string $rawJson, array $tools, callable $onToolCall, string $serverName = 'UniversalAgentOS-MCP-Server'): string
    {
        try {
            $req = McpMessage::fromJson($rawJson);
        } catch (\Throwable $e) {
            return McpMessage::error(null, -32700, 'Parse error: ' . $e->getMessage())->toJson();
        }
        $method = $req->method;
        $params = $req->params ?? [];
        try {
            $res = match ($method) {
                'initialize' => [
                    'protocolVersion' => '2024-11-05',
                    'capabilities' => ['tools' => ['listChanged' => false]],
                    'serverInfo' => ['name' => $serverName, 'version' => '2.0.0'],
                ],
                'notifications/initialized', 'ping' => [],
                'tools/list' => $this->buildToolList($tools),
                'tools/call' => $this->dispatchToolCall($params, $tools, $onToolCall),
                default => null,
            };
            if ($req->id === null) {
                return '';
            }
            if ($res === null) {
                return McpMessage::error($req->id, -32601, "Method not found: {$method}")->toJson();
            }
            return McpMessage::response($req->id, $res)->toJson();
        } catch (\Throwable $e) {
            return McpMessage::error($req->id, -32603, $e->getMessage())->toJson();
        }
    }

    /** @param callable(string):string $handler */
    public function listenStdio(callable $handler): void
    {
        while (($line = fgets(STDIN)) !== false) {
            $trimmed = trim($line);
            if ($trimmed === '') {
                continue;
            }
            $out = $handler($trimmed);
            if ($out !== '') {
                fwrite(STDOUT, $out . "\n");
                fflush(STDOUT);
            }
        }
    }

    /** @param array<string, array{description: string, inputSchema: array<string, mixed>}> $tools @return array<string, mixed> */
    private function buildToolList(array $tools): array
    {
        $list = [];
        foreach ($tools as $name => $spec) {
            $list[] = ['name' => $name, 'description' => $spec['description'], 'inputSchema' => $spec['inputSchema']];
        }
        return ['tools' => $list];
    }

    /**
     * @param array<string, mixed> $params
     * @param array<string, array{description: string, inputSchema: array<string, mixed>, handler: callable, requiresGate4: bool}> $tools
     * @param callable(string, array<string, mixed>, array<string, mixed>):array<string, mixed> $onToolCall
     * @return array<string, mixed>
     */
    private function dispatchToolCall(array $params, array $tools, callable $onToolCall): array
    {
        $name = (string)($params['name'] ?? '');
        $args = (array)($params['arguments'] ?? []);
        if ($name === '' || !isset($tools[$name])) {
            throw new \InvalidArgumentException("Tool not found: '{$name}'.");
        }
        return $onToolCall($name, $args, $tools[$name]);
    }
}
