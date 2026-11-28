<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use stdClass;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\NonceStoreInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Exceptions\KeyConfigurationException;
use UniversalAgentOS\Exceptions\NonceReplayException;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Hardened Ed25519 Gate 4 clearance verifier with mandatory append-only audit logging (REM-F-01).
 */
class Gate4Verifier implements Gate4VerifierInterface
{
    private Gate4PayloadValidator $payloadValidator;
    private Gate4OperationDetailValidator $detailValidator;

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly NonceStoreInterface $nonceStore,
        private readonly PathValidatorInterface $pathValidator,
        private readonly VerificationKeyProviderInterface $keyProvider,
        private readonly AuditLogWriterInterface $auditWriter,
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec(),
        ?Gate4OperationDetailValidator $detailValidator = null
    ) {
        $this->payloadValidator = new Gate4PayloadValidator($pathResolver, $this->codec);
        $this->detailValidator = $detailValidator ?? new Gate4OperationDetailValidator($pathValidator);
    }

    public function verifyToken(string $tokenJson, Gate4Request $request): Gate4Response
    {
        $auditRunId = $this->resolveAuditRunId($request);
        try {
            $parsed = $this->payloadValidator->decodeAndValidateEnvelope($this->readTokenInput($tokenJson));
            /** @var stdClass $payload */
            $payload = $parsed['payload'];
            $this->assertContextualBinding($payload, $request);
            $this->detailValidator->validate($payload, $request);
            $this->assertPrerequisiteIntegrity($payload, $request);

            $trustedKey = $this->keyProvider->getActivePublicKey((string)$payload->key_id);
            $preimage = Gate4PayloadValidator::DOMAIN_PREFIX . $parsed['canonical_bytes'];
            if (!sodium_crypto_sign_verify_detached($parsed['signature'], $preimage, $trustedKey->publicKeyRawBytes)) {
                throw new Gate4VerificationException('Ed25519 cryptographic signature verification failed.');
            }

            $nonce = (string)$payload->nonce;
            $this->assertNotRevoked($nonce);
            $this->nonceStore->consumeNonce($nonce, $request->taskId, (int)$payload->expires_at_utc);
            $details = [
                'task_id' => $request->taskId, 'stage' => $request->stage,
                'operation' => (string)$payload->operation, 'key_id' => (string)$payload->key_id, 'nonce' => $nonce,
            ];
            $this->auditWriter->appendEvent($auditRunId, 'GATE4_VERIFY_GRANTED', $details);
            return Gate4Response::granted((string)$payload->authorizer_id, $nonce, $parsed['canonical_bytes'], $details);
        } catch (NonceReplayException $e) {
            $this->auditWriter->appendEvent($auditRunId, 'GATE4_VERIFY_REPLAY_BLOCKED', ['task_id' => $request->taskId, 'operation' => $request->operation, 'reason' => $e->getMessage()]);
            throw $e;
        } catch (Gate4VerificationException|KeyConfigurationException $e) {
            $this->auditWriter->appendEvent($auditRunId, 'GATE4_VERIFY_REJECTED', ['task_id' => $request->taskId, 'operation' => $request->operation, 'reason' => $e->getMessage()]);
            throw $e;
        }
    }

    public function computeArtifactHashes(array $prerequisitePaths): array
    {
        $hashes = [];
        foreach ($prerequisitePaths as $key => $relPath) {
            $absPath = $this->pathValidator->validatePath($relPath, false);
            $hashes[$key] = is_file($absPath) ? hash('sha256', (string)file_get_contents($absPath)) : 'NOT_FOUND';
        }
        return $hashes;
    }

    private function readTokenInput(string $tokenInput): string
    {
        $raw = trim($tokenInput);
        if ($raw === '') {
            throw new Gate4VerificationException('Empty Gate 4 token payload.');
        }
        if (!str_starts_with($raw, '{')) {
            $canonical = $this->pathValidator->validatePath($raw, true);
            $fileContent = file_get_contents($canonical);
            if (!is_string($fileContent)) {
                throw new Gate4VerificationException("Failed reading Gate 4 token file: {$raw}");
            }
            return $fileContent;
        }
        return $raw;
    }

    private function assertContextualBinding(stdClass $payload, Gate4Request $request): void
    {
        $checks = [
            [(string)$payload->task_id !== $request->taskId, "Task ID mismatch: '{$payload->task_id}' != '{$request->taskId}'."],
            [(int)$payload->stage !== $request->stage, "Stage mismatch: {$payload->stage} != {$request->stage}."],
            [(string)$payload->operation !== $request->operation, "Operation mismatch: '{$payload->operation}' != '{$request->operation}'."],
            [$request->runId !== '' && (string)$payload->run_id !== $request->runId, 'Run ID mismatch.'],
            [$request->agentId !== '' && (string)$payload->agent_id !== $request->agentId, 'Agent ID mismatch.'],
            [$request->environmentFp !== '' && (string)$payload->environment_fp !== $request->environmentFp, 'Environment fingerprint mismatch.'],
        ];
        foreach ($checks as [$failed, $message]) {
            if ($failed) {
                throw new Gate4VerificationException($message);
            }
        }
    }

    private function assertPrerequisiteIntegrity(stdClass $payload, Gate4Request $request): void
    {
        if ($request->prerequisiteArtifacts === [] || (string)$payload->operation !== 'STAGE_ADVANCE') {
            return;
        }
        $certHashes = get_object_vars($payload->operation_details->prerequisite_cert_hashes);
        foreach ($this->computeArtifactHashes($request->prerequisiteArtifacts) as $key => $currentHash) {
            $tokenHashKey = str_ends_with($key, '_hash') ? $key : "{$key}_hash";
            if (!isset($certHashes[$tokenHashKey]) || !hash_equals((string)$certHashes[$tokenHashKey], $currentHash)) {
                throw new Gate4VerificationException("Prerequisite artifact '{$key}' missing or modified after Gate 4 grant.");
            }
        }
    }

    private function assertNotRevoked(string $nonce): void
    {
        $file = $this->pathResolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'revocations.json';
        $list = is_file($file) ? json_decode((string)file_get_contents($file), true) : [];
        if (is_array($list) && in_array($nonce, $list, true)) {
            throw new Gate4VerificationException("Gate 4 token nonce '{$nonce}' has been explicitly revoked.");
        }
    }

    private function resolveAuditRunId(Gate4Request $request): string
    {
        $raw = $request->runId !== '' ? $request->runId : $request->taskId;
        $clean = (string)preg_replace('/[^A-Za-z0-9_.\-]/', '_', $raw);
        return ($clean === '' || $clean === '.' || $clean === '..') ? 'gate4-unscoped' : substr($clean, 0, 96);
    }
}
