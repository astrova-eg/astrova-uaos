<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit\Anchor;

use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\DTO\AuditAnchorSubmission;
use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\Exceptions\AuditAnchorUnavailableException;
use UniversalAgentOS\Exceptions\AuditTamperException;

/**
 * 4-stage off-host WORM shipper executed exclusively inside isolated uaos_audit (Section 16.2).
 */
final class WormReplicationShipper
{
    public function __construct(
        private readonly AnchorLedgerRepository $ledger,
        private readonly HttpTransferExecutorInterface $httpExecutor,
        private readonly string $wormBaseUrl,
        private readonly string $projectHash,
        private readonly int $minRetentionSeconds = 86400
    ) {
    }

    public function buildObjectKey(string $runId, int $seq, string $chainHeadHash): string
    {
        return sprintf('projects/%s/runs/%s/seq-%08d-%s.worm.json', $this->projectHash, $runId, $seq, $chainHeadHash);
    }

    /**
     * Executes Stages 2-4 off-host WORM durability after Stage 1 local anchor commit.
     */
    public function replicateCommittedAnchor(AuditAnchorSubmission $sub, string $receiptJson): string
    {
        $objectKey = $this->buildObjectKey($sub->runId, $sub->seq, $sub->chainHeadHash);
        $envelopeJson = (string)json_encode([
            'project_hash' => $this->projectHash,
            'run_id' => $sub->runId,
            'seq' => $sub->seq,
            'chain_head_hash' => $sub->chainHeadHash,
            'request_id' => $sub->requestId,
            'receipt_json' => $receiptJson,
        ], JSON_UNESCAPED_SLASHES);
        $digestHex = hash('sha256', $envelopeJson);
        $url = rtrim($this->wormBaseUrl, '/') . '/' . $objectKey;

        // Stage 2: REMOTE_WRITE_ACCEPTED
        $putResp = $this->httpExecutor->execute(new HttpTransferRequest(
            'PUT',
            $url,
            [
                'Content-Type' => 'application/json',
                'Idempotency-Key' => $sub->requestId,
                'If-None-Match' => '*',
                'Content-Digest' => 'sha-256=' . $digestHex,
            ],
            $envelopeJson
        ));

        if (!in_array($putResp->statusCode, [200, 201, 409, 412], true)) {
            throw new AuditAnchorUnavailableException(
                AuditAnchorUnavailableException::CODE_REMOTE_WORM_UNREPLICATED
                . ": WORM upload returned HTTP {$putResp->statusCode}."
            );
        }

        // Stages 3 & 4 require explicit HEAD / receipt verification (HTTP 200 alone never sets remote_replicated=1)
        return $this->verifyAndPromote($sub->runId, $sub->seq, $sub->chainHeadHash, $digestHex, $objectKey);
    }

    /**
     * Reconciles lost-ack anchors crashed after Stage 2 before Stage 4 SQLite promotion.
     *
     * @return array<int, string> Confirmed object keys
     */
    public function reconcilePending(): array
    {
        $confirmed = [];
        foreach ($this->ledger->listUnreplicatedAnchors() as $row) {
            $runId = (string)$row['run_id'];
            $seq = (int)$row['seq'];
            $headHash = (string)$row['chain_head_hash'];
            $objectKey = (string)($row['remote_object_key'] ?: $this->buildObjectKey($runId, $seq, $headHash));
            $sub = new AuditAnchorSubmission($runId, $seq, $headHash, $seq - 1, (string)$row['payload_summary_hash'], (string)$row['request_id']);
            $confirmed[] = $this->replicateOrConfirmExisting($sub, (string)$row['receipt_json'], $objectKey);
        }
        return $confirmed;
    }

    private function replicateOrConfirmExisting(AuditAnchorSubmission $sub, string $receiptJson, string $objectKey): string
    {
        $digestHex = hash('sha256', (string)json_encode([
            'project_hash' => $this->projectHash,
            'run_id' => $sub->runId,
            'seq' => $sub->seq,
            'chain_head_hash' => $sub->chainHeadHash,
            'request_id' => $sub->requestId,
            'receipt_json' => $receiptJson,
        ], JSON_UNESCAPED_SLASHES));

        try {
            return $this->verifyAndPromote($sub->runId, $sub->seq, $sub->chainHeadHash, $digestHex, $objectKey);
        } catch (AuditAnchorUnavailableException) {
            return $this->replicateCommittedAnchor($sub, $receiptJson);
        }
    }

    private function verifyAndPromote(string $runId, int $seq, string $expectedChainHead, string $expectedDigest, string $objectKey): string
    {
        $headResp = $this->httpExecutor->execute(new HttpTransferRequest('HEAD', rtrim($this->wormBaseUrl, '/') . '/' . $objectKey));
        if ($headResp->statusCode < 200 || $headResp->statusCode >= 300) {
            throw new AuditAnchorUnavailableException(
                AuditAnchorUnavailableException::CODE_REMOTE_WORM_UNREPLICATED
                . ": WORM verification HEAD failed ({$headResp->statusCode})."
            );
        }

        $headers = array_change_key_case($headResp->headers, CASE_LOWER);
        $meta = $headResp->body !== '' ? json_decode($headResp->body, true) : [];
        if (!is_array($meta)) {
            $meta = [];
        }

        $actualKey = (string)($headers['x-worm-object-key'] ?? $meta['remote_object_key'] ?? '');
        $actualDigest = (string)($headers['x-worm-content-digest'] ?? $meta['content_digest_sha256'] ?? '');
        $actualHead = (string)($headers['x-worm-chain-head'] ?? $meta['chain_head_hash'] ?? '');
        $lockMode = strtoupper((string)($headers['x-worm-object-lock-mode'] ?? $meta['object_lock_mode'] ?? ''));
        $retainUntil = (int)($headers['x-worm-retain-until-utc'] ?? $meta['retain_until_utc'] ?? 0);

        if ($actualKey !== $objectKey || !hash_equals($expectedChainHead, $actualHead) || !hash_equals($expectedDigest, $actualDigest)) {
            $this->ledger->setHardLock('WORM Stage 3 identity/digest mismatch on ' . $objectKey);
            throw new AuditTamperException(AuditTamperException::CODE_AUDIT_TAMPER_DETECTED . ': Remote WORM identity/digest mismatch.');
        }
        if (!in_array($lockMode, ['COMPLIANCE', 'GOVERNANCE'], true) || $retainUntil < (time() + $this->minRetentionSeconds)) {
            throw new AuditAnchorUnavailableException(
                AuditAnchorUnavailableException::CODE_REMOTE_WORM_UNREPLICATED
                . ': WORM Object Lock retention unconfirmed.'
            );
        }

        $this->ledger->markRemoteReplicated($runId, $seq, $objectKey);
        return $objectKey;
    }
}
