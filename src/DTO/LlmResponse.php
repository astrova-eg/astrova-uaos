<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Normalized provider-neutral LLM completion response with exact token and micro-USD accounting.
 */
readonly class LlmResponse
{
    /**
     * @param array<int, array<string, mixed>> $toolCalls
     * @param array<string, mixed> $metadata
     */
    public function __construct(
        public string $driver,
        public string $modelId,
        public string $content,
        public array $toolCalls = [],
        public string $finishReason = 'stop',
        public int $inputTokens = 0,
        public int $outputTokens = 0,
        public int $costMicroUsd = 0,
        public int $latencyMs = 0,
        public array $metadata = []
    ) {
    }
}
