<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use Throwable;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gateway\ToctouCommitGuard;

/**
 * Gate 4 Evaluator: enforces healthy trust anchor / WORM replication, Ed25519 token verification,
 * replay nonce consumption, and pre-mutation TOCTOU target re-verification (REM-D-03).
 */
final class Gate4Evaluator extends AbstractGateEvaluator
{
    public function __construct(
        private readonly Gate4SignatureVerifier $signatureVerifier,
        private readonly AuditTrustAnchorInterface $trustAnchor,
        private readonly ?ToctouCommitGuard $toctouGuard = null,
        private readonly bool $requireRemoteWorm = true
    ) {
    }

    public function gateIndex(): int
    {
        return 4;
    }

    public function requiredPreviousGate(): ?int
    {
        return 3;
    }

    public function evaluate(GateEvaluationContext $context): GateCertificate
    {
        try {
            $anchor = $this->trustAnchor->verifyAnchoredHistory($context->runId);
        } catch (Throwable $e) {
            return $this->buildCertificate($context, false, ['error' => $e->getMessage()], 'AUDIT_ANCHOR_UNAVAILABLE');
        }
        if ($anchor->failureCode === 'HARD_LOCK' || !$anchor->valid) {
            return $this->buildCertificate($context, false, ['findings' => $anchor->findings], $anchor->failureCode === 'HARD_LOCK' ? 'HARD_LOCK' : 'AUDIT_ANCHOR_INVALID');
        }
        if ($anchor->hasUnanchoredTail) {
            return $this->buildCertificate($context, false, ['local_seq' => $anchor->highestLocalSeq, 'anchored_seq' => $anchor->highestAnchoredSeq], 'UNANCHORED_TAIL');
        }
        if ($this->requireRemoteWorm && !$anchor->remoteReplicated) {
            return $this->buildCertificate($context, false, ['run_id' => $context->runId], 'REMOTE_WORM_UNREPLICATED');
        }

        $operation = (string)($context->inputs['operation'] ?? 'STAGE_ADVANCE');
        $req = new Gate4Request(
            projectId: basename($context->projectRoot) ?: 'uaos',
            projectRoot: $context->projectRoot,
            taskId: $context->taskId,
            stage: $context->stage,
            clearedStage: $context->stage,
            operation: $operation,
            targetArtifacts: array_values(array_map('strval', (array)($context->inputs['target_artifacts'] ?? []))),
            prerequisiteArtifacts: (array)($context->inputs['prerequisite_artifacts'] ?? []),
            ttlSeconds: (int)($context->inputs['ttl_seconds'] ?? 3600),
            runId: $context->runId,
            agentId: $context->agentId,
            environmentFp: (string)($context->inputs['environment_fp'] ?? ''),
            operationDetails: (array)($context->inputs['operation_details'] ?? [])
        );

        try {
            $resp = $this->signatureVerifier->verifyBoundApproval($req, $context->gate4Token);
        } catch (Throwable $e) {
            return $this->buildCertificate($context, false, ['error' => $e->getMessage(), 'operation' => $operation], 'GATE4_SIGNATURE_INVALID');
        }

        if ($this->toctouGuard !== null) {
            foreach ((array)($context->inputs['toctou_targets'] ?? []) as $t) {
                if (!is_array($t) || empty($t['path'])) { continue; }
                try {
                    $this->toctouGuard->verifyS1Target((string)$t['path'], (string)($t['mode'] ?? 'overwrite'), isset($t['expected_hash']) ? (string)$t['expected_hash'] : null);
                } catch (Throwable $e) {
                    return $this->buildCertificate($context, false, ['target' => $t['path'], 'error' => $e->getMessage()], 'TOCTOU_CONFLICT', $resp->authorizer);
                }
            }
        }

        return $this->buildCertificate($context, true, ['operation' => $operation, 'nonce' => $resp->nonce, 'worm_replicated' => $anchor->remoteReplicated], null, $resp->authorizer);
    }
}
