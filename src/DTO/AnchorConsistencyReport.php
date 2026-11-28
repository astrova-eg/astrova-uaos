<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Verification summary reconciling local hash-chained JSONL run logs against anchors and WORM.
 */
readonly class AnchorConsistencyReport
{
    /**
     * @param array<int, string> $findings
     */
    public function __construct(
        public bool $valid,
        public string $runId,
        public int $highestLocalSeq,
        public ?string $localHeadHash,
        public int $highestAnchoredSeq = -1,
        public ?string $anchoredHeadHash = null,
        public bool $hasUnanchoredTail = false,
        public bool $remoteReplicated = false,
        public ?string $failureCode = null,
        public array $findings = []
    ) {
    }
}
