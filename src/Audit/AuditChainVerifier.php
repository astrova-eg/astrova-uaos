<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit;

use UniversalAgentOS\Contracts\AuditChainVerifierInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface;
use UniversalAgentOS\DTO\AnchorConsistencyReport;
use UniversalAgentOS\DTO\AuditCheckpointReceipt;
use UniversalAgentOS\DTO\AuditEvent;
use UniversalAgentOS\Exceptions\AuditTamperException;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Independent SHA-256 hash-chain and anchor-receipt consistency verifier (REM-F-01 / REM-F-02).
 */
final class AuditChainVerifier implements AuditChainVerifierInterface
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly ?VerificationKeyProviderInterface $keyProvider = null,
        private readonly AuditEventHasher $hasher = new AuditEventHasher(),
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec()
    ) {
    }

    public function verifyRunLog(
        string $runId,
        ?AuditCheckpointReceipt $anchorReceipt = null
    ): AnchorConsistencyReport {
        $path = $this->resolveRunPath($runId);
        if (!is_file($path)) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ": Run audit log '{$runId}' is missing.");
        }
        $parsed = $this->parseAndVerifyLines($path, $runId);
        if ($parsed['last_seq'] < 0) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ": Run audit log '{$runId}' is empty.");
        }

        $anchoredSeq = -1;
        $anchoredHash = null;
        $remoteReplicated = false;
        $hasUnanchoredTail = false;

        if ($anchorReceipt !== null) {
            $this->verifyAnchorReceipt($anchorReceipt, $runId, $parsed['hashes_by_seq']);
            $anchoredSeq = $anchorReceipt->seq;
            $anchoredHash = $anchorReceipt->chainHeadHash;
            $remoteReplicated = $anchorReceipt->remoteReplicated;
            $hasUnanchoredTail = $parsed['last_seq'] > $anchoredSeq;
        }

        return new AnchorConsistencyReport(
            true,
            $runId,
            $parsed['last_seq'],
            $parsed['head_hash'],
            $anchoredSeq,
            $anchoredHash,
            $hasUnanchoredTail,
            $remoteReplicated
        );
    }

    public function findEventByIdempotencyKey(string $runId, string $idempotencyKey): ?AuditEvent
    {
        $path = $this->resolveRunPath($runId);
        if (!is_file($path)) {
            return null;
        }
        $parsed = $this->parseAndVerifyLines($path, $runId);
        return $parsed['by_idempotency'][$idempotencyKey] ?? null;
    }

    public function verifyReceiptSignature(AuditCheckpointReceipt $receipt): void
    {
        if ($this->keyProvider === null) {
            return;
        }
        if (!$this->keyProvider->isKeyUsableAt($receipt->keyId, $receipt->issuedAtUtc)) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Anchor signing key invalid or revoked.');
        }
        $key = $this->keyProvider->getPublicKey($receipt->keyId);
        $sig = sodium_base642bin($receipt->signatureB64u, SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $preimage = AuditCheckpointReceipt::VERSION . "\n" . $this->codec->encodeObjectMap($receipt->toSignedPayloadArray());
        if (!sodium_crypto_sign_verify_detached($sig, $preimage, $key->publicKeyRawBytes)) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Invalid anchor receipt Ed25519 signature.');
        }
    }

    private function resolveRunPath(string $runId): string
    {
        if (preg_match('/^[A-Za-z0-9_.\-]{1,96}$/', $runId) !== 1 || $runId === '.' || $runId === '..') {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ": Invalid run identifier '{$runId}'.");
        }
        return $this->pathResolver->getProjectAuditRunsDir() . DIRECTORY_SEPARATOR . $runId . '.jsonl';
    }

    /** @return array{last_seq: int, head_hash: ?string, hashes_by_seq: array<int, string>, by_idempotency: array<string, AuditEvent>} */
    private function parseAndVerifyLines(string $path, string $runId): array
    {
        $fh = @fopen($path, 'rb');
        if ($fh === false) { throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ": Cannot read '{$runId}'."); }
        [$expectedSeq, $expectedPrev, $hashesBySeq, $byIdempotency] = [0, AuditEventHasher::GENESIS_PREV_HASH, [], []];

        try {
            while (($raw = fgets($fh)) !== false) {
                $line = rtrim($raw, "\r\n");
                if ($line === '') { continue; }
                if (!str_ends_with($raw, "\n") || preg_match('//u', $line) !== 1) {
                    throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ": Truncated or invalid UTF-8 line at seq {$expectedSeq}.");
                }
                $row = json_decode($line, true);
                if (!is_array($row) || !isset($row['run_id'], $row['seq'], $row['prev_hash'], $row['entry_hash'], $row['timestamp_utc'], $row['event_type'], $row['payload'])) {
                    throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ": Malformed audit entry at seq {$expectedSeq}.");
                }
                if ((string)$row['run_id'] !== $runId || (int)$row['seq'] !== $expectedSeq || !hash_equals($expectedPrev, (string)$row['prev_hash'])) {
                    throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ": Chain link mismatch at seq {$expectedSeq}.");
                }
                $idem = isset($row['idempotency_key']) && is_string($row['idempotency_key']) ? $row['idempotency_key'] : null;
                $payload = is_array($row['payload']) ? $row['payload'] : [];
                $recomputed = $this->hasher->computeEntryHash($runId, $expectedSeq, $expectedPrev, (string)$row['timestamp_utc'], (string)$row['event_type'], $payload, $idem);
                if (!hash_equals($recomputed, (string)$row['entry_hash'])) {
                    throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ": Hash verification failed at seq {$expectedSeq}.");
                }
                $hashesBySeq[$expectedSeq] = $recomputed;
                if ($idem !== null) { $byIdempotency[$idem] = new AuditEvent($runId, $expectedSeq, $expectedPrev, $recomputed, (string)$row['timestamp_utc'], (string)$row['event_type'], $payload, $idem); }
                $expectedPrev = $recomputed;
                $expectedSeq++;
            }
        } finally { fclose($fh); }

        return ['last_seq' => $expectedSeq - 1, 'head_hash' => $expectedSeq > 0 ? $expectedPrev : null, 'hashes_by_seq' => $hashesBySeq, 'by_idempotency' => $byIdempotency];
    }

    /** @param array<int, string> $hashesBySeq */
    private function verifyAnchorReceipt(AuditCheckpointReceipt $receipt, string $runId, array $hashesBySeq): void
    {
        if ($receipt->runId !== $runId || !isset($hashesBySeq[$receipt->seq])) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Anchored checkpoint sequence missing from local run log.');
        }
        if (!hash_equals($hashesBySeq[$receipt->seq], $receipt->chainHeadHash)) {
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Local run log diverged from anchored checkpoint hash.');
        }
        $this->verifyReceiptSignature($receipt);
    }
}
