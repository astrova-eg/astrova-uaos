<?php

declare(strict_types=1);

namespace UniversalAgentOS\Mcp;

use UniversalAgentOS\Exceptions\McpException;

/**
 * Decodes and buffers bounded JSON and SSE responses for StreamableHttpTransport (REM-E-02).
 */
final class HttpTransportStreamReader
{
    public const MAX_RESPONSE_BYTES = 2097152;

    /** @var array<int, McpMessage> */
    private array $queue = [];

    public function enqueueFromBody(string $body, string $contentType = ''): void
    {
        if (strlen($body) > self::MAX_RESPONSE_BYTES) {
            throw new McpException('Remote MCP response exceeded 2MB ceiling.');
        }
        $trimmed = trim($body);
        if ($trimmed === '') {
            return;
        }
        if (str_contains(strtolower($contentType), 'text/event-stream') || str_starts_with($trimmed, 'data:')) {
            foreach (preg_split('/\r?\n/', $trimmed) ?: [] as $line) {
                $line = trim($line);
                if (str_starts_with($line, 'data:')) {
                    $json = trim(substr($line, 5));
                    if ($json !== '' && $json !== '[DONE]') {
                        $this->queue[] = McpMessage::fromJson($json);
                    }
                }
            }
            return;
        }
        $this->queue[] = McpMessage::fromJson($trimmed);
    }

    public function dequeue(): ?McpMessage
    {
        return $this->queue !== [] ? array_shift($this->queue) : null;
    }

    public function clear(): void
    {
        $this->queue = [];
    }
}
