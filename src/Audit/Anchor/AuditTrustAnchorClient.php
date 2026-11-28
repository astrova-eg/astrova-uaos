<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit\Anchor;

use UniversalAgentOS\Contracts\AuditChainVerifierInterface;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Security\InternalHmacKeyProviderInterface;
use UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\M2mIpcFrameHeader;
use UniversalAgentOS\DTO\M2mKeyring;
use UniversalAgentOS\Exceptions\AuditAnchorUnavailableException;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Runner-side IPC client anchoring checkpoints with bounded retries, replay LRU, and Ed25519 receipt verify (REM-F-02).
 */
final class AuditTrustAnchorClient implements AuditTrustAnchorInterface
{
    private const MAX_RETRIES = 2;
    private const SLIDING_CACHE_LIMIT = 512;

    /** @var array<string, AuditCheckpointReceipt> */
    private array $latestReceipts = [];
    /** @var array<string, true> */
    private array $seenResponseNonces = [];
    /** @var null|callable(string):string */
    private $transport;

    /** @param callable(string):string|null $transport */
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly VerificationKeyProviderInterface $keyProvider,
        private readonly InternalHmacKeyProviderInterface $hmacProvider,
        private readonly AuditChainVerifierInterface $chainVerifier,
        ?callable $transport = null,
        private readonly M2mFrameCodec $frameCodec = new M2mFrameCodec(),
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec(),
        private readonly ?string $overridePipeHelperExe = null
    ) {
        $this->transport = $transport;
    }

    public function anchorCheckpoint(AuditAnchorSubmission $submission, bool $strictSync = true): AuditCheckpointReceipt
    {
        $keyring = $this->hmacProvider->loadForRole('uaos_runner', 'runner-to-audit');
        $body = (string)json_encode($submission->toArray(), JSON_UNESCAPED_SLASHES);
        $lastError = null;

        for ($attempt = 0; $attempt <= self::MAX_RETRIES; $attempt++) {
            $reqNonce = bin2hex(random_bytes(16));
            $reqFrame = $this->frameCodec->encodeRequestFrame(
                $keyring, 'runner-to-audit', 'ANCHOR_CHECKPOINT', 'uaos_runner', 'uaos_audit',
                $submission->requestId, $reqNonce, $body
            );
            try {
                $receipt = $this->verifyAndHydrateResponse($this->dispatchRawFrame($reqFrame), $keyring, $submission, $reqNonce);
                $this->latestReceipts[$submission->runId] = $receipt;
                return $receipt;
            } catch (AuditTamperException $e) {
                throw $e;
            } catch (\Throwable $e) {
                $lastError = $e;
            }
        }

        throw new AuditAnchorUnavailableException(
            AuditAnchorUnavailableException::CODE_AUDIT_ANCHOR_UNAVAILABLE . ': ' . ($lastError?->getMessage() ?? 'anchor failed'),
            0,
            $lastError
        );
    }

    public function verifyAnchoredHistory(string $runId): AnchorConsistencyReport
    {
        return $this->chainVerifier->verifyRunLog($runId, $this->latestReceipts[$runId] ?? null);
    }

    public function setKnownReceipt(AuditCheckpointReceipt $receipt): void
    {
        $this->latestReceipts[$receipt->runId] = $receipt;
    }

    private function dispatchRawFrame(string $reqFrame): string
    {
        if ($this->transport !== null) {
            return ($this->transport)($reqFrame);
        }
        $pipeExe = $this->overridePipeHelperExe ?? ($this->pathResolver->getPackageResourcesDir() . '/../bin/win32/uaos-win32-pipe.exe');
        if (!is_file($pipeExe)) {
            throw new AuditAnchorUnavailableException('Missing uaos-win32-pipe.exe helper binary.');
        }
        $pipeName = '\\\\.\\pipe\\uaos-audit-anchor-' . $this->pathResolver->getProjectHash();
        $proc = @proc_open([$pipeExe, 'call', '--pipe=' . $pipeName, '--timeout-ms=3000'], [0 => ['pipe', 'rb'], 1 => ['pipe', 'wb'], 2 => ['pipe', 'wb']], $pipes, null, null, ['bypass_shell' => true]);
        if (!is_resource($proc)) {
            throw new AuditAnchorUnavailableException('Unable to launch uaos-win32-pipe.exe call.');
        }
        fwrite($pipes[0], $reqFrame);
        fclose($pipes[0]);
        $stdout = (string)stream_get_contents($pipes[1]);
        $stderr = (string)stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exitCode = proc_close($proc);
        if ($exitCode !== 0 || strlen($stdout) < 8) {
            throw new AuditAnchorUnavailableException("Pipe transport failed ({$exitCode}): {$stderr}");
        }
        return $stdout;
    }

    private function verifyAndHydrateResponse(string $rawResp, M2mKeyring $keyring, AuditAnchorSubmission $sub, string $reqNonce): AuditCheckpointReceipt
    {
        $parsed = $this->frameCodec->parseAndVerifyHeader($rawResp, $keyring, M2mIpcFrameHeader::VERSION_RESPONSE, 'runner-to-audit');
        $header = $parsed['header'];
        if ($header->requestId !== $sub->requestId || !hash_equals($reqNonce, (string)$header->requestNonceEcho) || $header->nonce === $reqNonce) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Response request_id or nonce echo mismatch.');
        }
        $cacheKey = $header->keyId . ':' . $header->nonce;
        if (isset($this->seenResponseNonces[$cacheKey])) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Duplicate response_nonce within active TTL.');
        }
        $this->seenResponseNonces[$cacheKey] = true;
        if (count($this->seenResponseNonces) > self::SLIDING_CACHE_LIMIT) {
            array_shift($this->seenResponseNonces);
        }

        $body = $this->frameCodec->verifyAndDecodeBody($header, $parsed['body_bytes']);
        foreach (['version', 'run_id', 'seq', 'chain_head_hash', 'request_id', 'request_nonce_echo', 'key_id', 'issued_at_utc', 'signature_b64u'] as $k) {
            if (!isset($body[$k])) { throw new AuditTamperException("Malformed anchor receipt field '{$k}'."); }
        }
        $receipt = new AuditCheckpointReceipt((string)$body['version'], (string)$body['run_id'], (int)$body['seq'], (string)$body['chain_head_hash'], (string)$body['request_id'], (string)$body['request_nonce_echo'], (string)$body['key_id'], (int)$body['issued_at_utc'], (string)$body['signature_b64u'], (bool)($body['remote_replicated'] ?? false), isset($body['remote_object_key']) ? (string)$body['remote_object_key'] : null);
        $this->chainVerifier->verifyReceiptSignature($receipt);
        if ($receipt->runId !== $sub->runId || $receipt->seq !== $sub->seq || $receipt->requestId !== $sub->requestId || $receipt->requestNonceEcho === '' || !hash_equals($sub->chainHeadHash, $receipt->chainHeadHash)) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Anchor receipt claim mismatch.');
        }
        return $receipt;
    }
}
