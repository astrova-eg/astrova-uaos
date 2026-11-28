<?php

declare(strict_types=1);

namespace UniversalAgentOS\Llm;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\DTO\LlmEndpointConfig;
use UniversalAgentOS\Exceptions\LlmConfigurationException;

/**
 * Validates configured LLM endpoints, model allowlists, context bounds, and exact micro-USD token rates (REM-B-01).
 */
final class LlmModelAllowlistValidator
{
    private const ALLOWED_DRIVERS = ['openai', 'anthropic', 'gemini'];

    public function loadFromProjectConfig(PathResolverInterface $pathResolver): LlmEndpointConfig
    {
        $cfgPath = $pathResolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'config.json';
        if (!is_file($cfgPath)) {
            throw new LlmConfigurationException("Missing workspace config.json for LLM configuration at {$cfgPath}.");
        }
        $data = json_decode((string)file_get_contents($cfgPath), true);
        $llm = is_array($data) ? ($data['llm'] ?? null) : null;
        if (!is_array($llm)) {
            throw new LlmConfigurationException('Missing "llm" configuration block in .agent-os/config.json.');
        }
        return new LlmEndpointConfig(
            driver: (string)($llm['driver'] ?? ''),
            endpointUrl: (string)($llm['endpoint_url'] ?? ''),
            allowedModels: (array)($llm['allowed_models'] ?? []),
            connectTimeoutMs: (int)($llm['connect_timeout_ms'] ?? 5000),
            requestTimeoutMs: (int)($llm['request_timeout_ms'] ?? 60000),
            streamIdleTimeoutMs: (int)($llm['stream_idle_timeout_ms'] ?? 15000),
            maxRetries: (int)($llm['max_retries'] ?? 3)
        );
    }

    /** @return array<string, mixed> */
    public function assertAllowed(LlmEndpointConfig $cfg, string $driver, string $modelId): array
    {
        if (!in_array($cfg->driver, self::ALLOWED_DRIVERS, true) || $cfg->driver !== $driver) {
            throw new LlmConfigurationException("LLM driver '{$driver}' rejected (configured: '{$cfg->driver}').");
        }
        if (filter_var($cfg->endpointUrl, FILTER_VALIDATE_URL) === false || !preg_match('/^https?:\/\//i', $cfg->endpointUrl)) {
            throw new LlmConfigurationException("Invalid LLM endpoint URL '{$cfg->endpointUrl}'.");
        }
        $meta = $cfg->allowedModels[$modelId] ?? null;
        if (!is_array($meta)) {
            throw new LlmConfigurationException("Model '{$modelId}' is not present in LLM allowed_models allowlist.");
        }
        if ((int)($meta['context_window'] ?? 0) <= 0) {
            throw new LlmConfigurationException("Allowlisted model '{$modelId}' missing valid positive context_window.");
        }
        return $meta;
    }

    public function calculateCostMicroUsd(LlmEndpointConfig $cfg, string $modelId, int $inputTokens, int $outputTokens): int
    {
        $meta = $this->assertAllowed($cfg, $cfg->driver, $modelId);
        $rates = (array)($meta['cost_rates_microusd'] ?? $meta);
        $inRate = (int)($rates['input_per_million'] ?? $rates['input_cost_per_million_microusd'] ?? 0);
        $outRate = (int)($rates['output_per_million'] ?? $rates['output_cost_per_million_microusd'] ?? 0);
        return (int)ceil((max(0, $inputTokens) * $inRate + max(0, $outputTokens) * $outRate) / 1000000);
    }
}
