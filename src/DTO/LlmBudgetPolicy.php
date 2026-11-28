<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Authoritative runtime quotas and cost ceilings for LLM sessions (Section 12.1).
 */
readonly class LlmBudgetPolicy
{
    public function __construct(
        public int $maxTurnsPerRun = 20,
        public int $maxRequestsPerSession = 40,
        public int $maxInputTokensPerRequest = 100000,
        public int $maxOutputTokensPerRequest = 8192,
        public int $maxTokensPerSession = 250000,
        public int $maxSessionCostMicroUsd = 5000000,
        public int $maxDailyProjectCostMicroUsd = 50000000
    ) {
    }
}
