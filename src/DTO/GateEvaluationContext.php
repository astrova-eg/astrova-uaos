<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Execution context provided to GateEvaluatorInterface instances for ordered Gate 0-5 evaluation.
 */
readonly class GateEvaluationContext
{
    /**
     * @param array<string, mixed> $inputs
     * @param array<int, GateCertificate> $priorCertificates
     */
    public function __construct(
        public string $runId,
        public string $taskId,
        public int $stage,
        public string $agentId,
        public string $projectRoot,
        public array $inputs = [],
        public ?string $gate4Token = null,
        public array $priorCertificates = []
    ) {
    }
}
