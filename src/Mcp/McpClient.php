<?php

declare(strict_types=1);

namespace UniversalAgentOS\Mcp;

use UniversalAgentOS\Contracts\McpClientInterface;
use UniversalAgentOS\Exceptions\McpException;

/**
 * MCP Client bound to McpServerRegistry governance seal and tool allowlist (REM-E-02).
 */
class McpClient implements McpClientInterface
{
    private bool $connected = false;
    /** @var array<string, mixed> */
    private array $serverCapabilities = [];
    private int $nextId = 1;
    /** @var \Closure(string):bool|null */
    private readonly ?\Closure $toolAllowGuard;

    public function __construct(
        private readonly McpTransportInterface $transport,
        private readonly ?string $governanceSeal = null,
        ?callable $toolAllowGuard = null
    ) {
        $this->toolAllowGuard = $toolAllowGuard !== null ? $toolAllowGuard(...) : null;
    }

    public function connect(): array
    {
        if ($this->transport instanceof StdioTransport) {
            $this->transport->start();
        }
        $req = McpMessage::request($this->nextId++, 'initialize', [
            'protocolVersion' => '2024-11-05',
            'capabilities' => ['tools' => new \stdClass()],
            'clientInfo' => ['name' => 'UniversalAgentOS', 'version' => '2.0.0'],
        ]);
        $this->transport->send($req);
        $resp = $this->transport->receive(10);
        if ($resp === null || $resp->error !== null) {
            $msg = $resp?->error['message'] ?? 'Timed out waiting for MCP initialize handshake.';
            throw new McpException("MCP connection handshake failed: {$msg}");
        }
        $this->serverCapabilities = (array)($resp->result ?? []);
        $this->connected = true;
        $this->transport->send(McpMessage::notification('notifications/initialized'));
        return $this->serverCapabilities;
    }

    public function discoverTools(): array
    {
        $this->assertConnected();
        $this->transport->send(McpMessage::request($this->nextId++, 'tools/list'));
        $resp = $this->transport->receive(10);
        if ($resp === null || $resp->error !== null) {
            throw new McpException('Failed to list MCP tools: ' . ($resp?->error['message'] ?? 'No response.'));
        }
        $tools = (array)($resp->result['tools'] ?? []);
        if ($this->toolAllowGuard !== null) {
            $guard = $this->toolAllowGuard;
            $tools = array_values(array_filter($tools, static fn (array $t): bool => $guard((string)($t['name'] ?? ''))));
        }
        return $tools;
    }

    public function callTool(string $toolName, array $arguments = []): array
    {
        if ($this->governanceSeal === null || $this->governanceSeal === '') {
            throw new McpException('UNGOVERNED_MCP_CLIENT_BLOCKED: Bare McpClient::callTool() rejected; invoke via GovernedMcpProxy.');
        }
        if ($this->toolAllowGuard !== null && !($this->toolAllowGuard)($toolName)) {
            throw new McpException("Tool '{$toolName}' denied by registered MCP server allowlist.");
        }
        $this->assertConnected();
        $this->transport->send(McpMessage::request($this->nextId++, 'tools/call', ['name' => $toolName, 'arguments' => $arguments]));
        $resp = $this->transport->receive(15);
        if ($resp === null) {
            throw new McpException("Timed out calling MCP tool '{$toolName}'.");
        }
        if ($resp->error !== null) {
            throw new McpException("MCP tool error ({$toolName}): " . ($resp->error['message'] ?? 'Unknown error'));
        }
        return (array)($resp->result ?? []);
    }

    public function disconnect(): void { $this->transport->close(); $this->connected = false; }
    public function isConnected(): bool { return $this->connected && $this->transport->isOpen(); }

    /** @return array<string, mixed> */
    public function getDiagnostics(): array
    {
        return ['connected' => $this->isConnected(), 'capabilities' => $this->serverCapabilities, 'transport' => $this->transport->getDiagnostics()];
    }

    private function assertConnected(): void
    {
        if (!$this->isConnected()) {
            throw new McpException('MCP Client is not connected to peer server.');
        }
    }
}
