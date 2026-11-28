<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Provider-neutral outbound LLM completion request (Section 12.1).
 */
readonly class LlmRequest
{
    /**
     * @param array<int, array<string, mixed>> $messages
     * @param array<int, array<string, mixed>> $tools
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        public string $runId,
        public string $sessionId,
        public string $agentId,
        public string $driver,
        public string $modelId,
        public array $messages,
        public array $tools = [],
        public int $maxOutputTokens = 4096,
        public float $temperature = 0.0,
        public array $metadata = []
    ) {
    }
}
