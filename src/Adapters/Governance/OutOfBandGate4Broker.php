<?php

declare(strict_types=1);

namespace UniversalAgentOS\Adapters\Governance;

use UniversalAgentOS\Contracts\Adapters\Gate4ApprovalBrokerInterface;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Response;

/**
 * Mediates out-of-band Gate 4 human authorization challenges and Ed25519 token verification (REM-H-02).
 * Private signing keys remain strictly absent from runtime code (HD-02).
 */
final class OutOfBandGate4Broker implements Gate4ApprovalBrokerInterface
{
    public function __construct(
        private readonly Gate4VerifierInterface $gate4Verifier,
        private readonly PathResolverInterface $pathResolver,
        private readonly AuditLogWriterInterface $auditWriter
    ) {
    }

    public function submitAndVerify(Gate4Request $request): Gate4Response
    {
        $safeTask = preg_replace('/[^a-zA-Z0-9._-]/', '_', $request->taskId) ?: 'task';
        $pendingDir = $this->pathResolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'gate4-pending';
        if (!is_dir($pendingDir)) {
            mkdir($pendingDir, 0755, true);
        }

        $challengePath = $pendingDir . DIRECTORY_SEPARATOR . $safeTask . '.challenge.json';
        $responsePath = $pendingDir . DIRECTORY_SEPARATOR . $safeTask . '.response.json';
        $runId = $request->runId !== '' ? $request->runId : 'GATE4-' . $safeTask;

        $scopeDigest = hash('sha256', json_encode([
            'project_id' => $request->projectId,
            'task_id' => $request->taskId,
            'stage' => $request->stage,
            'operation' => $request->operation,
            'targets' => $request->targetArtifacts,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));

        $tokenJson = isset($request->operationDetails['gate4_token_json']) && is_string($request->operationDetails['gate4_token_json'])
            ? $request->operationDetails['gate4_token_json']
            : (is_file($responsePath) ? (string)file_get_contents($responsePath) : null);

        if (is_file($challengePath)) {
            $existing = json_decode((string)file_get_contents($challengePath), true);
            if (is_array($existing) && ($existing['scope_digest'] ?? '') !== $scopeDigest) {
                $this->auditWriter->appendEvent($runId, 'GATE4_DUPLICATE_CONFLICT', ['task_id' => $request->taskId]);
                return Gate4Response::rejected('Duplicate conflicting Gate 4 request rejected while challenge pending.', ['reason_code' => 'GATE4_DUPLICATE_CONFLICT']);
            }
        }

        if ($tokenJson === null || trim($tokenJson) === '') {
            $nonce = bin2hex(random_bytes(16));
            $now = time();
            $payload = [
                'schema_version' => '2',
                'alg' => 'Ed25519',
                'scope_digest' => $scopeDigest,
                'run_id' => $runId,
                'task_id' => $request->taskId,
                'agent_id' => $request->agentId,
                'stage' => $request->stage,
                'operation' => $request->operation,
                'environment_fp' => $request->environmentFp,
                'issued_at_utc' => $now,
                'expires_at_utc' => $now + max(60, $request->ttlSeconds),
                'nonce' => $nonce,
                'operation_details' => $request->operationDetails,
            ];
            $canonical = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            $challengeSha = hash('sha256', $canonical);
            file_put_contents($challengePath, json_encode(['payload' => $payload, 'challenge_sha256' => $challengeSha, 'scope_digest' => $scopeDigest], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), LOCK_EX);
            $this->auditWriter->appendEvent($runId, 'GATE4_CHALLENGE_ISSUED', ['task_id' => $request->taskId, 'challenge_sha256' => $challengeSha, 'nonce' => $nonce]);

            return new Gate4Response(false, 'AWAITING_GATE4', 'Out-of-band human Ed25519 approval required.', null, null, $nonce, [
                'challenge_path' => $challengePath,
                'challenge_sha256' => $challengeSha,
                'scope_digest' => $scopeDigest,
            ]);
        }

        try {
            $response = $this->gate4Verifier->verifyToken($tokenJson, $request);
            if (is_file($challengePath)) { @unlink($challengePath); }
            if (is_file($responsePath)) { @unlink($responsePath); }
            $this->auditWriter->appendEvent($runId, 'GATE4_APPROVED', ['task_id' => $request->taskId, 'authorizer' => $response->authorizer, 'nonce' => $response->nonce]);
            return $response;
        } catch (Gate4VerificationException $e) {
            $this->auditWriter->appendEvent($runId, 'GATE4_VERIFICATION_FAILED', ['task_id' => $request->taskId, 'error' => $e->getMessage()]);
            return Gate4Response::rejected($e->getMessage(), ['reason_code' => 'GATE4_VERIFICATION_FAILED']);
        }
    }
}
