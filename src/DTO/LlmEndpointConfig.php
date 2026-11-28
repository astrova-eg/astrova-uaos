<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Validated LLM transport configuration and pinned model allowlist entry.
 */
readonly class LlmEndpointConfig
{
    /**
     * @param array<string, array<string, mixed>> $allowedModels
     */
    public function __construct(
        public string $driver,
        public string $endpointUrl,
        public array $allowedModels,
        public int $connectTimeoutMs = 5000,
        public int $requestTimeoutMs = 60000,
        public int $streamIdleTimeoutMs = 15000,
        public int $maxRetries = 3
    ) {
    }

    /**
     * Hydrates optional config only when an active driver, endpoint URL, and model allowlist exist.
     *
     * @param array<string, mixed> $data
     */
    public static function fromArray(array $data): ?self
    {
        if (($data['enabled'] ?? true) === false) {
            return null;
        }
        $driver = is_string($data['driver'] ?? null) ? trim($data['driver']) : '';
        $url = is_string($data['endpoint_url'] ?? ($data['base_url'] ?? null))
            ? trim((string)($data['endpoint_url'] ?? $data['base_url']))
            : '';
        $models = $data['allowed_models'] ?? null;
        if ($driver === '' || $url === '' || !is_array($models) || $models === []) {
            return null;
        }

        return new self(
            driver: $driver,
            endpointUrl: $url,
            allowedModels: $models,
            connectTimeoutMs: max(500, (int)($data['connect_timeout_ms'] ?? 5000)),
            requestTimeoutMs: max(1000, (int)($data['request_timeout_ms'] ?? 60000)),
            streamIdleTimeoutMs: max(1000, (int)($data['stream_idle_timeout_ms'] ?? 15000)),
            maxRetries: max(0, (int)($data['max_retries'] ?? 3))
        );
    }
}
