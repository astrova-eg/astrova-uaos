<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bridge;

use UniversalAgentOS\Audit\Anchor\M2mFrameCodec;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Security\InternalHmacKeyProviderInterface;
use UniversalAgentOS\Contracts\WindowsRunnerBridgeInterface;
use UniversalAgentOS\DTO\M2mIpcFrameHeader;
use UniversalAgentOS\DTO\RunStatus;
use UniversalAgentOS\DTO\RunSubmission;
use UniversalAgentOS\DTO\RunTicket;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;
use UniversalAgentOS\Security\Canonical\PlatformGuard;

/**
 * Authenticated M2M IPC client for dev_submitter/cli roles communicating with isolated uaos-runner daemon (REM-G-01).
 */
final class RunnerBridgeClient implements WindowsRunnerBridgeInterface
{
    private const CHANNEL = 'dev-to-runner';
    private const MAX_NONCES = 512;

    /** @var null|callable(string):string */
    private $transport;

    /** @var array<string, true> */
    private array $seenResponseNonces = [];

    /** @param callable(string):string|null $transport */
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly InternalHmacKeyProviderInterface $hmacProvider,
        ?callable $transport = null,
        private readonly M2mFrameCodec $codec = new M2mFrameCodec(),
        private readonly string $senderRole = 'uaos_dev_submitter',
        private readonly ?string $overridePipeHelperExe = null
    ) {
        PlatformGuard::assert64BitAndExtensions();
        $this->transport = $transport;
    }

    public function submitRun(RunSubmission $submission): RunTicket
    {
        $runId = trim((string)($submission->metadata['run_id'] ?? ('RUN-' . bin2hex(random_bytes(6)))));
        $meta = $submission->metadata;
        $meta['run_id'] = $runId;
        $res = $this->call('SUBMIT_RUN', [
            'run_id' => $runId, 'task_id' => $submission->taskId, 'task_prompt' => $submission->taskPrompt,
            'agent_id' => $submission->agentId, 'stage' => $submission->stage, 'inputs' => $submission->inputs,
            'metadata' => $meta, 'gate4_token' => $submission->gate4Token,
        ]);
        return new RunTicket((string)$res['run_id'], (string)$res['task_id'], (string)$res['request_id'], (string)$res['status'], (string)$res['accepted_at_utc']);
    }

    public function resumeGate4(string $runId, string $gate4TokenJson): RunStatus
    {
        return $this->hydrateStatus($this->call('RESUME_GATE4', ['run_id' => $runId, 'gate4_token' => $gate4TokenJson]));
    }

    public function pollStatus(string $runId): RunStatus
    {
        return $this->hydrateStatus($this->call('POLL_RUN_STATUS', ['run_id' => $runId]));
    }

    public function cancelRun(string $runId, string $reason): RunStatus
    {
        return $this->hydrateStatus($this->call('CANCEL_RUN', ['run_id' => $runId, 'reason' => $reason]));
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function call(string $op, array $payload): array
    {
        $keyring = $this->hmacProvider->loadForRole($this->senderRole, self::CHANNEL);
        $reqId = 'BRG-' . bin2hex(random_bytes(8));
        $nonce = bin2hex(random_bytes(16));
        $frame = $this->codec->encodeRequestFrame(
            $keyring, self::CHANNEL, $op, $this->senderRole, 'uaos_runner',
            $reqId, $nonce, (string)json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)
        );
        $rawResp = $this->dispatchRaw($frame);
        $parsed = $this->codec->parseAndVerifyHeader($rawResp, $keyring, M2mIpcFrameHeader::VERSION_RESPONSE, self::CHANNEL);
        $hdr = $parsed['header'];
        if ($hdr->requestId !== $reqId || !hash_equals($nonce, (string)$hdr->requestNonceEcho) || $hdr->nonce === $nonce) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Runner bridge nonce echo mismatch.');
        }
        $cacheKey = $hdr->keyId . ':' . $hdr->nonce;
        if (isset($this->seenResponseNonces[$cacheKey])) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Runner bridge replay nonce detected.');
        }
        $this->seenResponseNonces[$cacheKey] = true;
        if (count($this->seenResponseNonces) > self::MAX_NONCES) {
            array_shift($this->seenResponseNonces);
        }
        $body = $this->codec->verifyAndDecodeBody($hdr, $parsed['body_bytes']);
        $body['request_id'] = $reqId;
        return $body;
    }

    private function dispatchRaw(string $frame): string
    {
        if ($this->transport !== null) {
            return ($this->transport)($frame);
        }
        $exe = $this->overridePipeHelperExe ?? ($this->pathResolver->getPackageResourcesDir() . '/../bin/win32/uaos-win32-pipe.exe');
        if (!is_file($exe)) {
            throw new EnvironmentIncompatibleException('Missing uaos-win32-pipe.exe for RunnerBridgeClient.');
        }
        $pipe = '\\\\.\\pipe\\uaos-runner-' . $this->pathResolver->getProjectHash();
        $proc = @proc_open([$exe, 'call', '--pipe=' . $pipe, '--timeout-ms=5000'], [0 => ['pipe', 'rb'], 1 => ['pipe', 'wb'], 2 => ['pipe', 'wb']], $p, null, null, ['bypass_shell' => true]);
        if (!is_resource($proc)) {
            throw new EnvironmentIncompatibleException('Failed starting pipe client to uaos-runner.');
        }
        fwrite($p[0], $frame);
        fclose($p[0]);
        $out = (string)stream_get_contents($p[1]);
        $err = (string)stream_get_contents($p[2]);
        fclose($p[1]);
        fclose($p[2]);
        if (proc_close($proc) !== 0 || strlen($out) < 8) {
            throw new EnvironmentIncompatibleException("Runner bridge pipe unreachable: {$err}");
        }
        return $out;
    }

    /** @param array<string, mixed> $body */
    private function hydrateStatus(array $body): RunStatus
    {
        return new RunStatus(
            (string)($body['run_id'] ?? ''),
            (string)($body['task_id'] ?? ''),
            (string)($body['lifecycle_state'] ?? 'UNKNOWN'),
            (int)($body['stage'] ?? 1),
            isset($body['exit_code']) ? (int)$body['exit_code'] : null,
            isset($body['audit_confirmation_state']) ? (string)$body['audit_confirmation_state'] : null,
            isset($body['error_code']) ? (string)$body['error_code'] : null,
            is_array($body['details'] ?? null) ? $body['details'] : []
        );
    }
}
