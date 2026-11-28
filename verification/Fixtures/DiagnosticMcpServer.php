<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification\Fixtures;

use UniversalAgentOS\Contracts\McpServerInterface;
use UniversalAgentOS\Mcp\JsonRpcDispatcher;

/**
 * Isolated verification-only MCP test server fixture moved out of src/ and bin/ (REM-E-02).
 */
final class DiagnosticMcpServer implements McpServerInterface
{
    /** @var array<string, array{description: string, inputSchema: array<string, mixed>, handler: callable, requiresGate4: bool}> */
    private array $tools = [];
    private readonly string $testWorkspace;
    private readonly JsonRpcDispatcher $dispatcher;

    public function __construct(?string $testWorkspace = null)
    {
        $this->testWorkspace = $testWorkspace ?? sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_mcp_diag_' . bin2hex(random_bytes(4));
        if (!is_dir($this->testWorkspace)) {
            mkdir($this->testWorkspace, 0755, true);
        }
        $this->dispatcher = new JsonRpcDispatcher();
        $this->registerDiagnosticTools();
    }

    public function registerTool(string $name, string $description, array $inputSchema, callable $handler, bool $requiresGate4 = false): void
    {
        $this->tools[$name] = ['description' => $description, 'inputSchema' => $inputSchema, 'handler' => $handler, 'requiresGate4' => $requiresGate4];
    }

    public function handleJsonRpc(string $rawJson): string
    {
        return $this->dispatcher->dispatch($rawJson, $this->tools, function (string $name, array $args, array $spec): array {
            if (($spec['requiresGate4'] ?? false) === true && trim((string)($args['gate4_token'] ?? '')) === '') {
                return ['content' => [['type' => 'text', 'text' => "Gate 4 Clearance Denied: Tool '{$name}' unauthorized."]], 'isError' => true];
            }
            $res = ($spec['handler'])($args);
            return is_array($res) && isset($res['content']) ? $res : ['content' => [['type' => 'text', 'text' => (string)$res]], 'isError' => false];
        }, 'UAOS-Diagnostic-MCP');
    }

    public function listenStdio(): void { $this->dispatcher->listenStdio(fn (string $raw): string => $this->handleJsonRpc($raw)); }
    public function getTestWorkspace(): string { return $this->testWorkspace; }

    public function cleanup(): void
    {
        if (!is_dir($this->testWorkspace)) { return; }
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->testWorkspace, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) {
            $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname());
        }
        @rmdir($this->testWorkspace);
    }

    private function registerDiagnosticTools(): void
    {
        $this->registerTool('test_read', 'Diagnostic read-only tool', ['type' => 'object', 'properties' => ['key' => ['type' => 'string']]], static fn (array $a): array => ['content' => [['type' => 'text', 'text' => 'READ_SUCCESS: ' . (string)($a['key'] ?? 'default')]], 'isError' => false]);
        $this->registerTool('test_write', 'Diagnostic write tool', ['type' => 'object', 'properties' => ['filename' => ['type' => 'string'], 'content' => ['type' => 'string']]], function (array $a): array {
            $file = basename((string)($a['filename'] ?? 'diag.txt'));
            file_put_contents($this->testWorkspace . DIRECTORY_SEPARATOR . $file, (string)($a['content'] ?? ''));
            return ['content' => [['type' => 'text', 'text' => "WRITE_SUCCESS: {$file}"]], 'isError' => false];
        });
        $this->registerTool('test_unauthorized_write', 'Diagnostic denied write tool', ['type' => 'object', 'properties' => ['filename' => ['type' => 'string']]], static fn (): array => ['content' => [['type' => 'text', 'text' => 'Gate 4 Clearance Denied: Unauthorized write attempt.']], 'isError' => true], true);
        $this->registerTool('test_invalid_args', 'Validates numeric arguments', ['type' => 'object', 'properties' => ['expected_number' => ['type' => 'number']]], static fn (array $a): array => (!isset($a['expected_number']) || !is_numeric($a['expected_number']))
            ? ['content' => [['type' => 'text', 'text' => 'Invalid argument: expected_number must be numeric.']], 'isError' => true]
            : ['content' => [['type' => 'text', 'text' => 'VALID_NUMBER: ' . $a['expected_number']]], 'isError' => false]);
        $this->registerTool('test_error', 'Intentionally throws error', ['type' => 'object'], static function (): never { throw new \RuntimeException('Intentional diagnostic error'); });
        $this->registerTool('test_timeout', 'Diagnostic timeout stub', ['type' => 'object'], static function (array $a): array { usleep((int)(($a['delay_ms'] ?? 50) * 1000)); return ['content' => [['type' => 'text', 'text' => 'TIMEOUT_DONE']], 'isError' => false]; });
        $this->registerTool('test_evidence', 'Generates synthetic evidence record', ['type' => 'object', 'properties' => ['action' => ['type' => 'string']]], static fn (array $a): array => ['content' => [['type' => 'text', 'text' => 'EVIDENCE_GENERATED: ' . (string)($a['action'] ?? 'UNKNOWN')]], 'isError' => false]);
    }
}
