<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Runner-to-Audit IPC submission payload requesting monotonic checkpoint anchoring.
 */
readonly class AuditAnchorSubmission
{
    public function __construct(
        public string $runId,
        public int $seq,
        public string $chainHeadHash,
        public int $prevAnchorSeq,
        public string $payloadSummaryHash,
        public string $requestId
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'run_id' => $this->runId,
            'seq' => $this->seq,
            'chain_head_hash' => $this->chainHeadHash,
            'prev_anchor_seq' => $this->prevAnchorSeq,
            'payload_summary_hash' => $this->payloadSummaryHash,
            'request_id' => $this->requestId,
        ];
    }
}
