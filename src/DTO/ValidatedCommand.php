<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Structured non-shell executable specification validated by CommandPolicyInterface (REM-E-01).
 */
readonly class ValidatedCommand
{
    /**
     * @param array<int, string> $argv
     * @param array<string, string> $allowedEnv
     * @param array<int, string> $validatedOperands
     */
    public function __construct(
        public string $executablePath,
        public string $executableSha256,
        public array $argv,
        public string $workingDirectory,
        public bool $requiresGate4,
        public string $commandHash,
        public string $ruleId,
        public array $allowedEnv = [],
        public array $validatedOperands = [],
        public ?string $gate4Nonce = null
    ) {
    }
}
