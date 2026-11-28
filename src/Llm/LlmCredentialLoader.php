<?php

declare(strict_types=1);

namespace UniversalAgentOS\Llm;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\LlmConfigurationException;

/**
 * Loads LLM provider API keys exclusively from runner-scoped ProgramData secrets store (zero .env reads) (REM-B-01).
 */
final class LlmCredentialLoader
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly ?string $overrideKeyPath = null
    ) {
    }

    public function loadSecret(string $driver, string $runtimeRole = 'runner'): string
    {
        $role = strtolower(trim($runtimeRole));
        if (in_array($role, ['prod', 'laravel_web', 'dev_submitter', 'uaos_dev_submitter', 'web'], true)) {
            throw new LlmConfigurationException("Role '{$runtimeRole}' is prohibited from accessing runner llm.key.");
        }
        $keyPath = $this->overrideKeyPath
            ?? ($this->pathResolver->getProgramDataProjectDir() . DIRECTORY_SEPARATOR . 'secrets' . DIRECTORY_SEPARATOR . 'runner' . DIRECTORY_SEPARATOR . 'llm.key');
        $norm = strtolower(str_replace('\\', '/', $keyPath));
        if (str_contains($norm, '/.agent-os/') || str_contains($norm, '/.env')) {
            throw new LlmConfigurationException('LLM credentials must never reside inside workspace .agent-os/ or .env*.');
        }
        if (!is_file($keyPath)) {
            throw new LlmConfigurationException("Missing runner LLM credential file at '{$keyPath}'.");
        }
        $raw = file_get_contents($keyPath);
        if (!is_string($raw) || trim($raw) === '' || str_contains($raw, "\0")) {
            throw new LlmConfigurationException("Empty or corrupt runner LLM credential file at '{$keyPath}'.");
        }
        $trimmed = trim($raw);
        if (str_starts_with($trimmed, '{')) {
            $json = json_decode($trimmed, true);
            if (!is_array($json)) {
                throw new LlmConfigurationException('Malformed JSON in runner llm.key.');
            }
            $val = $json['drivers'][$driver]['api_key'] ?? $json[$driver] ?? $json['api_key'] ?? '';
            $trimmed = is_string($val) ? trim($val) : '';
        }
        if ($trimmed === '') {
            throw new LlmConfigurationException("No credential configured for LLM driver '{$driver}'.");
        }
        return $trimmed;
    }
}
