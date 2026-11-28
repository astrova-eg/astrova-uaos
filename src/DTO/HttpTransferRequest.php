<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Validated outbound HTTP transfer specification with pinned DNS resolution targets and stream caps.
 */
readonly class HttpTransferRequest
{
    /**
     * @param array<string, string> $headers
     * @param array<int, string> $pinnedResolveEntries Entries formatted as host:port:ip
     */
    public function __construct(
        public string $method,
        public string $url,
        public array $headers = [],
        public ?string $body = null,
        public array $pinnedResolveEntries = [],
        public int $connectTimeoutMs = 5000,
        public int $requestTimeoutMs = 30000,
        public int $maxHeaderBytes = 16384,
        public int $maxBodyBytes = 2097152,
        public int $maxRedirects = 0
    ) {
    }
}
