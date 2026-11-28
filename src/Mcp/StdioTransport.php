<?php

declare(strict_types=1);

namespace UniversalAgentOS\Mcp;

use UniversalAgentOS\Exceptions\McpException;
use UniversalAgentOS\Security\Command\ExecutableIntegrityVerifier;

/**
 * Local MCP STDIO Transport using direct non-shell process invocation and scrubbed env (REM-E-02).
 */
class StdioTransport implements McpTransportInterface
{
    private const BLOCKED_SHELLS = ['cmd', 'powershell', 'pwsh', 'sh', 'bash', 'zsh', 'dash', 'ksh', 'cscript', 'wscript', 'mshta'];
    private const ALLOWED_OS_ENV = ['SystemRoot', 'SYSTEMDRIVE', 'COMSPEC', 'WINDIR', 'TMP', 'TEMP', 'PATH'];
    private const MAX_FRAME_BYTES = 1048576;

    /** @var resource|null */
    private $process = null;
    /** @var array<int, resource> */
    private array $pipes = [];
    private ?string $pinnedExeSha256 = null;
    private string $readBuffer = '';

    /** @param array<int, string> $arguments @param array<string, string> $env */
    public function __construct(
        private readonly string $command,
        private readonly array $arguments = [],
        private readonly array $env = [],
        private readonly ExecutableIntegrityVerifier $integrity = new ExecutableIntegrityVerifier()
    ) {
    }

    public function start(): void
    {
        if ($this->isOpen()) {
            return;
        }
        $exeInfo = $this->integrity->verifyExecutable($this->command);
        if (in_array($exeInfo['name'], self::BLOCKED_SHELLS, true)) {
            throw new McpException("Shell wrapper executable '{$exeInfo['name']}' rejected for MCP STDIO transport.");
        }
        $this->pinnedExeSha256 = $exeInfo['sha256'];
        $argv = array_merge([$exeInfo['path']], $this->arguments);
        $cleanEnv = $this->buildScrubbedEnv();
        $spec = [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = @proc_open($argv, $spec, $pipes, null, $cleanEnv, ['bypass_shell' => true]);
        if (!is_resource($proc)) {
            throw new McpException("Failed to start local MCP STDIO process: {$this->command}");
        }
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        $this->process = $proc;
        $this->pipes = $pipes;
    }

    public function send(McpMessage $message): void
    {
        if (!$this->isOpen()) {
            throw new McpException('Cannot send message: STDIO transport is not open.');
        }
        $json = $message->toJson();
        if (preg_match('/[\r\n\0]/', $json) === 1 || strlen($json) > self::MAX_FRAME_BYTES) {
            throw new McpException('Invalid or oversized STDIO JSON-RPC frame.');
        }
        if (@fwrite($this->pipes[0], $json . "\n") === false) {
            throw new McpException('Failed writing MCP message to STDIO pipe.');
        }
        @fflush($this->pipes[0]);
    }

    public function receive(int $timeoutSeconds = 10): ?McpMessage
    {
        if (!$this->isOpen()) {
            throw new McpException('Cannot receive message: STDIO transport is not open.');
        }
        $deadline = microtime(true) + max(1, $timeoutSeconds);
        while (microtime(true) < $deadline) {
            if (($nl = strpos($this->readBuffer, "\n")) !== false) {
                $line = trim(substr($this->readBuffer, 0, $nl));
                $this->readBuffer = substr($this->readBuffer, $nl + 1);
                if ($line !== '') { return McpMessage::fromJson($line); }
            }
            $read = [$this->pipes[1]];
            $w = $e = null;
            $ready = @stream_select($read, $w, $e, 0, 200000);
            if ($ready > 0) {
                $chunk = fread($this->pipes[1], 65536);
                if ($chunk === '' && feof($this->pipes[1])) { break; }
                if (is_string($chunk) && $chunk !== '') {
                    $this->readBuffer .= $chunk;
                    if (strlen($this->readBuffer) > self::MAX_FRAME_BYTES) {
                        throw new McpException('MCP STDIO inbound message exceeded 1MB ceiling.');
                    }
                    continue;
                }
            }
            $st = proc_get_status($this->process);
            if (!($st['running'] ?? false) && feof($this->pipes[1])) { break; }
        }
        return null;
    }

    public function close(): void
    {
        foreach ($this->pipes as $p) { if (is_resource($p)) { @fclose($p); } }
        $this->pipes = [];
        $this->readBuffer = '';
        if (is_resource($this->process)) { @proc_terminate($this->process); @proc_close($this->process); }
        $this->process = null;
    }

    public function isOpen(): bool
    {
        if (!is_resource($this->process)) { return false; }
        return (bool)(proc_get_status($this->process)['running'] ?? false);
    }

    /** @return array<string, mixed> */
    public function getDiagnostics(): array
    {
        return ['transport' => 'stdio', 'command' => $this->command, 'exe_sha256' => $this->pinnedExeSha256, 'open' => $this->isOpen()];
    }

    /** @return array<string, string> */
    private function buildScrubbedEnv(): array
    {
        $clean = [];
        foreach (self::ALLOWED_OS_ENV as $k) {
            $v = getenv($k);
            if (is_string($v) && $v !== '') { $clean[$k] = $v; }
        }
        foreach ($this->env as $k => $v) {
            $key = (string)$k;
            $val = (string)$v;
            if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $key) !== 1 || str_starts_with(strtoupper($key), 'AGENT_OS_')
                || preg_match('/(SECRET|TOKEN|PASSWORD|PRIVATE|KEY|CREDENTIAL)/i', $key) === 1 || str_contains($val, "\0")) {
                throw new McpException("Blocked secret or invalid environment variable '{$key}' in STDIO child environment.");
            }
            $clean[$key] = $val;
        }
        return $clean;
    }

    public function __destruct() { $this->close(); }
}
