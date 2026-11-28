<?php

declare(strict_types=1);

namespace UniversalAgentOS\Mcp;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\McpConfigurationException;

/**
 * Fail-closed registry of configured external MCP servers binding governed McpClient instances (REM-E-02).
 */
class McpServerRegistry
{
    /** @var array<string, array<string, mixed>> */
    private array $servers = [];
    /** @var array<string, McpClient> */
    private array $clients = [];

    public function __construct(private readonly PathResolverInterface $pathResolver)
    {
        $this->loadFromConfig();
    }

    /** @param array<string, mixed> $serverConfig */
    public function registerServer(string $serverId, array $serverConfig): void
    {
        $id = trim($serverId);
        if ($id === '' || preg_match('/^[a-zA-Z0-9._-]+$/', $id) !== 1) {
            throw new McpConfigurationException("Invalid MCP server ID '{$serverId}'.");
        }
        $this->servers[$id] = array_merge(['enabled' => true, 'allowed_tools' => []], $serverConfig);
        unset($this->clients[$id]);
    }

    public function unregisterServer(string $serverId): void
    {
        unset($this->servers[$serverId], $this->clients[$serverId]);
    }

    public function enableServer(string $serverId): void
    {
        if (!isset($this->servers[$serverId])) {
            throw new McpConfigurationException("Cannot enable unknown MCP server '{$serverId}'.");
        }
        $this->servers[$serverId]['enabled'] = true;
    }

    public function disableServer(string $serverId): void
    {
        if (!isset($this->servers[$serverId])) {
            return;
        }
        $this->servers[$serverId]['enabled'] = false;
        if (isset($this->clients[$serverId])) {
            $this->clients[$serverId]->disconnect();
            unset($this->clients[$serverId]);
        }
    }

    public function isToolAllowed(string $serverId, string $toolName): bool
    {
        $cfg = $this->servers[$serverId] ?? null;
        if ($cfg === null || !($cfg['enabled'] ?? false)) {
            return false;
        }
        $allowed = $cfg['allowed_tools'] ?? [];
        if ($allowed === []) {
            return false;
        }
        return in_array('*', $allowed, true) || in_array($toolName, $allowed, true);
    }

    /** @return array<string, mixed> */
    public function getServerConfig(string $serverId): array
    {
        $cfg = $this->servers[$serverId] ?? null;
        if ($cfg === null) {
            throw new McpConfigurationException("MCP server '{$serverId}' is not registered.");
        }
        if (!($cfg['enabled'] ?? false)) {
            throw new McpConfigurationException("MCP server '{$serverId}' is disabled.");
        }
        return $cfg;
    }

    public function getClient(string $serverId): McpClient
    {
        $cfg = $this->getServerConfig($serverId);
        if (isset($this->clients[$serverId])) {
            return $this->clients[$serverId];
        }
        $type = strtolower((string)($cfg['transport'] ?? ''));
        $transport = match ($type) {
            'stdio' => $this->buildStdioTransport($serverId, $cfg),
            'http', 'streamable_http' => $this->buildHttpTransport($serverId, $cfg),
            default => throw new McpConfigurationException("Unsupported MCP transport '{$type}' on server '{$serverId}'."),
        };
        $seal = hash_hmac('sha256', $serverId, __FILE__);
        return $this->clients[$serverId] = new McpClient($transport, $seal, fn (string $tool): bool => $this->isToolAllowed($serverId, $tool));
    }

    /** @return array<string, array<string, mixed>> */
    public function all(): array { return $this->servers; }

    /** @param array<string, mixed> $cfg */
    private function buildStdioTransport(string $serverId, array $cfg): StdioTransport
    {
        $cmd = trim((string)($cfg['command'] ?? ''));
        if ($cmd === '') {
            throw new McpConfigurationException("STDIO MCP server '{$serverId}' missing executable command.");
        }
        return new StdioTransport($cmd, (array)($cfg['args'] ?? []), (array)($cfg['env'] ?? []));
    }

    /** @param array<string, mixed> $cfg */
    private function buildHttpTransport(string $serverId, array $cfg): StreamableHttpTransport
    {
        $url = trim((string)($cfg['url'] ?? ''));
        if ($url === '') {
            throw new McpConfigurationException("HTTP MCP server '{$serverId}' missing endpoint url.");
        }
        return new StreamableHttpTransport($url, (array)($cfg['headers'] ?? []), (int)($cfg['timeout'] ?? 15), (bool)($cfg['allow_private'] ?? false));
    }

    private function loadFromConfig(): void
    {
        $path = $this->pathResolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'mcp-servers.json';
        if (!is_file($path)) {
            return;
        }
        $data = json_decode((string)file_get_contents($path), true);
        if (!is_array($data)) {
            throw new McpConfigurationException("Malformed MCP registry configuration JSON at {$path}.");
        }
        foreach (($data['servers'] ?? $data) as $id => $cfg) {
            if (is_string($id) && is_array($cfg)) {
                $this->registerServer($id, $cfg);
            }
        }
    }
}
