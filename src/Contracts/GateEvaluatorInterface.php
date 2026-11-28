<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;

/**
 * Single ordered Gate 0-5 evaluator contract (REM-D-02 / REM-D-03).
 */
interface GateEvaluatorInterface
{
    public function gateIndex(): int;

    public function requiredPreviousGate(): ?int;

    public function evaluate(GateEvaluationContext $context): GateCertificate;
}
