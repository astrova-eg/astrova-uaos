<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bridge;

use PDO;
use UniversalAgentOS\Audit\Anchor\M2mFrameCodec;
use UniversalAgentOS\Contracts\Adapters\AdapterLifecycleTerminatorInterface;
use UniversalAgentOS\Contracts\Security\InternalHmacKeyProviderInterface;
use UniversalAgentOS\DTO\M2mIpcFrameHeader;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Runtime\RunStateRepository;
use UniversalAgentOS\Runtime\StageOutcomeMapper;
use UniversalAgentOS\Runtime\TaskEnvelope;

/**
 * Runner-role IPC handler verifying M2M HMAC frames, caller SID, replay nonces, and executing Orchestrator (REM-G-01).
 */
final class RunnerBridgeServer
{
    private const CHANNEL = 'dev-to-runner';

    /** @param array<int, string>|null $allowedCallerSids */
    public function __construct(
        private readonly Orchestrator $orchestrator,
        private readonly RunStateRepository $runStates,
        private readonly AdapterLifecycleTerminatorInterface $terminator,
        private readonly InternalHmacKeyProviderInterface $hmacProvider,
        private readonly PDO $pdo,
        private readonly M2mFrameCodec $codec = new M2mFrameCodec(),
        private readonly ?array $allowedCallerSids = null
    ) {
        $this->pdo->exec('CREATE TABLE IF NOT EXISTS bridge_seen_nonces (channel TEXT NOT NULL, key_id TEXT NOT NULL, nonce TEXT NOT NULL, seen_at_utc INTEGER NOT NULL, expires_at_utc INTEGER NOT NULL, PRIMARY KEY (channel, key_id, nonce))');
    }

    public function handleRawFrame(string $rawFrame, string $callerSid, ?int $nowUtc = null): string
    {
        if ($this->allowedCallerSids !== null && !in_array(strtoupper($callerSid), array_map('strtoupper', $this->allowedCallerSids), true)) {
            throw new AuditTamperException("Unauthorized runner pipe caller SID '{$callerSid}'.");
        }
        $keyring = $this->hmacProvider->loadForRole('uaos_runner', self::CHANNEL);
        $now = $nowUtc ?? time();
        $parsed = $this->codec->parseAndVerifyHeader($rawFrame, $keyring, M2mIpcFrameHeader::VERSION_REQUEST, self::CHANNEL, $now);
        /** @var M2mIpcFrameHeader $hdr */
        $hdr = $parsed['header'];
        $this->consumeNonce($hdr, $now);

        $body = $this->codec->verifyAndDecodeBody($hdr, $parsed['body_bytes']);
        $resp = match ($hdr->op) {
            'SUBMIT_RUN' => $this->handleSubmit($body),
            'RESUME_GATE4' => $this->handleResumeGate4($body),
            'POLL_RUN_STATUS' => $this->handlePoll((string)($body['run_id'] ?? '')),
            'CANCEL_RUN' => $this->handleCancel((string)($body['run_id'] ?? ''), (string)($body['reason'] ?? 'Cancelled via bridge')),
            default => throw new AuditTamperException("Unsupported runner IPC op '{$hdr->op}'."),
        };

        return $this->codec->encodeResponseFrame(
            $keyring, $hdr, 'OK', (string)json_encode($resp, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR),
            bin2hex(random_bytes(16)), $now
        );
    }

    /** @param array<string, mixed> $body @return array<string, mixed> */
    private function handleSubmit(array $body): array
    {
        $runId = trim((string)($body['run_id'] ?? ('RUN-' . bin2hex(random_bytes(6)))));
        $meta = (array)($body['metadata'] ?? []);
        $meta['run_id'] = $runId;
        $env = new TaskEnvelope(
            (string)($body['task_id'] ?? 'T-' . bin2hex(random_bytes(4))),
            (string)($body['task_prompt'] ?? ''),
            isset($body['agent_id']) && is_string($body['agent_id']) && $body['agent_id'] !== '' ? $body['agent_id'] : 'ORCH-001',
            (int)($body['stage'] ?? 1),
            (array)($body['inputs'] ?? []),
            $meta,
            isset($body['gate4_token']) && is_string($body['gate4_token']) ? $body['gate4_token'] : null
        );
        $res = $this->orchestrator->execute($env);
        $rec = $this->runStates->findRun($runId);
        return [
            'run_id' => $runId, 'task_id' => $env->taskId,
            'status' => $rec?->status ?? $res->status,
            'accepted_at_utc' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
    }

    /** @param array<string, mixed> $body @return array<string, mixed> */
    private function handleResumeGate4(array $body): array
    {
        $runId = trim((string)($body['run_id'] ?? ''));
        $rec = $this->runStates->findRun($runId);
        if ($rec === null) {
            return ['run_id' => $runId, 'task_id' => '', 'lifecycle_state' => 'BLOCKED', 'stage' => 1, 'error_code' => 'RUN_NOT_FOUND'];
        }
        $env = new TaskEnvelope($rec->taskId, 'Resumed Stage Gate 4 task', $rec->agentId, max(10, $rec->stage), [], ['run_id' => $runId], (string)($body['gate4_token'] ?? ''));
        $res = $this->orchestrator->execute($env);
        return $this->statusArray($runId, $res->exitCode, $res->status);
    }

    /** @return array<string, mixed> */
    private function handlePoll(string $runId): array
    {
        return $this->statusArray($runId);
    }

    /** @return array<string, mixed> */
    private function handleCancel(string $runId, string $reason): array
    {
        $rec = $this->runStates->findRun($runId);
        if ($rec !== null) {
            $this->terminator->terminateByCancellation($rec->taskId, $reason);
            $fresh = $this->runStates->findRun($runId);
            if ($fresh !== null && !in_array($fresh->status, [StageOutcomeMapper::STATE_CANCELLED, StageOutcomeMapper::STATE_CLOSED_VERIFIED, StageOutcomeMapper::STATE_HARD_LOCK], true)) {
                $this->runStates->transition($runId, $fresh->status, StageOutcomeMapper::STATE_CANCELLED, $fresh->stage, $reason);
            }
        }
        return $this->statusArray($runId, 2, StageOutcomeMapper::STATE_CANCELLED);
    }

    /** @return array<string, mixed> */
    private function statusArray(string $runId, ?int $exitCode = null, ?string $fallbackState = null): array
    {
        $rec = $this->runStates->findRun($runId);
        return [
            'run_id' => $runId, 'task_id' => $rec?->taskId ?? '', 'lifecycle_state' => $rec?->status ?? ($fallbackState ?? 'NOT_FOUND'),
            'stage' => $rec?->stage ?? 1, 'exit_code' => $exitCode, 'audit_confirmation_state' => $rec?->auditConfirmationState,
        ];
    }

    private function consumeNonce(M2mIpcFrameHeader $hdr, int $now): void
    {
        try {
            $st = $this->pdo->prepare('INSERT INTO bridge_seen_nonces (channel, key_id, nonce, seen_at_utc, expires_at_utc) VALUES (:c, :k, :n, :s, :e)');
            $st->execute([':c' => $hdr->channel, ':k' => $hdr->keyId, ':n' => $hdr->nonce, ':s' => $now, ':e' => $hdr->expiresAtUtc]);
        } catch (\Throwable $e) {
            throw new AuditTamperException("Runner bridge IPC replay detected ({$hdr->nonce}).", 0, $e);
        }
    }
}
