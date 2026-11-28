<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit\Anchor;

use UniversalAgentOS\Contracts\Security\InternalHmacKeyProviderInterface;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\M2mIpcFrameHeader;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Isolated uaos_audit anchor server validating caller SID, 2-segment HMAC, idempotency, and receipts (REM-F-02).
 */
final class AuditAnchorServer
{
    /**
     * @param array<int, string>|null $allowedCallerSids
     */
    public function __construct(
        private readonly AnchorLedgerRepository $ledger,
        private readonly InternalHmacKeyProviderInterface $hmacProvider,
        private readonly string $anchorSigningKeyId,
        private readonly string $anchorSigningSecretKeyBytes,
        private readonly M2mFrameCodec $frameCodec = new M2mFrameCodec(),
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec(),
        private readonly ?WormReplicationShipper $wormShipper = null,
        private readonly ?array $allowedCallerSids = null
    ) {
        if (strlen($this->anchorSigningSecretKeyBytes) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
            throw new AuditTamperException('Invalid SYSTEM_ANCHOR Ed25519 secret key length.');
        }
    }

    /**
     * Handles one raw length-prefixed request frame with verified impersonated Win32 caller SID.
     */
    public function handleRawFrame(string $rawFrame, string $callerSid, ?int $nowUtc = null): string
    {
        if ($this->allowedCallerSids !== null && !in_array(strtoupper($callerSid), array_map('strtoupper', $this->allowedCallerSids), true)) {
            throw new AuditTamperException("Unauthorized pipe caller SID '{$callerSid}'.");
        }
        if ($this->ledger->isHardLocked()) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_CONFLICT_REWRITE_ATTEMPT . ': Audit anchor service is in HARD_LOCK.');
        }

        $keyring = $this->hmacProvider->loadForRole('uaos_audit', 'runner-to-audit');
        $now = $nowUtc ?? time();
        $parsed = $this->frameCodec->parseAndVerifyHeader($rawFrame, $keyring, M2mIpcFrameHeader::VERSION_REQUEST, 'runner-to-audit', $now);
        /** @var M2mIpcFrameHeader $reqHeader */
        $reqHeader = $parsed['header'];

        // Insert (channel, key_id, nonce) BEFORE decoding body JSON (Section 13.3 defense)
        $this->ledger->consumeIpcNonce($reqHeader->channel, $reqHeader->keyId, $reqHeader->nonce, $reqHeader->expiresAtUtc, $now);

        $body = $this->frameCodec->verifyAndDecodeBody($reqHeader, $parsed['body_bytes']);
        if ($reqHeader->op !== 'ANCHOR_CHECKPOINT') {
            throw new AuditTamperException("Unsupported anchor IPC operation '{$reqHeader->op}'.");
        }

        $sub = $this->extractSubmission($body, $reqHeader->requestId);
        $remoteObjectKey = $this->wormShipper?->buildObjectKey($sub->runId, $sub->seq, $sub->chainHeadHash);

        $commit = $this->ledger->commitAnchorIdempotent(
            $sub,
            $reqHeader->nonce,
            fn (): string => $this->signReceipt($sub, $reqHeader->nonce, $now, false, $remoteObjectKey),
            $remoteObjectKey
        );

        $receiptJson = $commit['receipt_json'];
        if (!$commit['idempotent_replay'] && $this->wormShipper !== null) {
            $this->wormShipper->replicateCommittedAnchor($sub, $receiptJson);
            $receiptJson = $this->updateReceiptRemoteReplicated($receiptJson);
        }

        return $this->frameCodec->encodeResponseFrame(
            $keyring,
            $reqHeader,
            'OK',
            $receiptJson,
            bin2hex(random_bytes(16)),
            $now
        );
    }

    /** @param array<string, mixed> $body */
    private function extractSubmission(array $body, string $headerRequestId): AuditAnchorSubmission
    {
        foreach (['run_id', 'seq', 'chain_head_hash', 'prev_anchor_seq', 'payload_summary_hash', 'request_id'] as $k) {
            if (!isset($body[$k])) {
                throw new AuditTamperException("Missing anchor submission field '{$k}'.");
            }
        }
        if ((string)$body['request_id'] !== $headerRequestId) {
            throw new AuditTamperException('Submission request_id mismatches authenticated IPC header.');
        }
        return new AuditAnchorSubmission(
            (string)$body['run_id'],
            (int)$body['seq'],
            (string)$body['chain_head_hash'],
            (int)$body['prev_anchor_seq'],
            (string)$body['payload_summary_hash'],
            (string)$body['request_id']
        );
    }

    private function signReceipt(
        AuditAnchorSubmission $sub,
        string $requestNonceEcho,
        int $now,
        bool $remoteReplicated,
        ?string $remoteObjectKey
    ): string {
        $signedPayload = [
            'version' => AuditCheckpointReceipt::VERSION,
            'run_id' => $sub->runId,
            'seq' => $sub->seq,
            'chain_head_hash' => $sub->chainHeadHash,
            'request_id' => $sub->requestId,
            'request_nonce_echo' => $requestNonceEcho,
            'key_id' => $this->anchorSigningKeyId,
            'issued_at_utc' => $now,
        ];
        $preimage = AuditCheckpointReceipt::VERSION . "\n" . $this->codec->encodeObjectMap($signedPayload);
        $sigB64u = sodium_bin2base64(
            sodium_crypto_sign_detached($preimage, $this->anchorSigningSecretKeyBytes),
            SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING
        );

        $full = $signedPayload + [
            'signature_b64u' => $sigB64u,
            'remote_replicated' => $remoteReplicated,
            'remote_object_key' => $remoteObjectKey,
        ];
        return (string)json_encode($full, JSON_UNESCAPED_SLASHES);
    }

    private function updateReceiptRemoteReplicated(string $receiptJson): string
    {
        $decoded = json_decode($receiptJson, true);
        if (is_array($decoded)) {
            $decoded['remote_replicated'] = true;
            return (string)json_encode($decoded, JSON_UNESCAPED_SLASHES);
        }
        return $receiptJson;
    }
}
