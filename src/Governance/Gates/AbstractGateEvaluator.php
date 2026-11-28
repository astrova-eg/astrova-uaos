<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use UniversalAgentOS\Contracts\GateEvaluatorInterface;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;

/**
 * Shared cryptographic certificate builder for ordered Gate 0-5 evaluators (REM-D-02).
 */
abstract class AbstractGateEvaluator implements GateEvaluatorInterface
{
    /**
     * @param array<string, mixed> $details
     */
    protected function buildCertificate(
        GateEvaluationContext $context,
        bool $passed,
        array $details = [],
        ?string $failureCode = null,
        ?string $authorizerId = null
    ): GateCertificate {
        $prereqHashes = [];
        foreach ($context->priorCertificates as $prior) {
            if ($prior instanceof GateCertificate) {
                $prereqHashes['gate_' . $prior->gateIndex] = $prior->certHashSha256;
            }
        }
        ksort($prereqHashes);

        $certificateId = sprintf('GATE%d-%s-%s', $this->gateIndex(), gmdate('YmdHis'), substr(bin2hex(random_bytes(4)), 0, 8));
        $decision = $passed ? 'PASS' : 'FAIL';
        $issuedAtUtc = gmdate('Y-m-d\TH:i:s\Z');

        $payload = [
            'certificate_id' => $certificateId,
            'run_id' => $context->runId,
            'gate_index' => $this->gateIndex(),
            'decision' => $decision,
            'issued_at_utc' => $issuedAtUtc,
            'prerequisite_cert_hashes' => $prereqHashes,
            'authorizer_id' => $authorizerId,
            'details' => $details,
            'failure_code' => $failureCode,
        ];
        $hash = hash('sha256', json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));

        return new GateCertificate(
            certificateId: $certificateId,
            runId: $context->runId,
            gateIndex: $this->gateIndex(),
            decision: $decision,
            certHashSha256: $hash,
            issuedAtUtc: $issuedAtUtc,
            prerequisiteCertHashes: $prereqHashes,
            authorizerId: $authorizerId,
            details: $details,
            failureCode: $failureCode
        );
    }
}
