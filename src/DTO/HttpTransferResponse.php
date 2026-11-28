<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Bounded HTTP response captured by streaming transfer execution.
 */
readonly class HttpTransferResponse
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        public int $statusCode,
        public array $headers,
        public string $body,
        public int $receivedHeaderBytes = 0,
        public int $receivedBodyBytes = 0,
        public string $effectiveUrl = ''
    ) {
    }
}
