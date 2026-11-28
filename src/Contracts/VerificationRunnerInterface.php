<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\VerificationPlan;
use UniversalAgentOS\DTO\VerificationSuiteSummary;

/**
 * Deterministic verification runner executing allowlisted syntax, governance, build, and security checks.
 */
interface VerificationRunnerInterface
{
    /**
     * @throws \UniversalAgentOS\Exceptions\VerificationException
     */
    public function runSuite(string $runId, VerificationPlan $plan): VerificationSuiteSummary;
}
