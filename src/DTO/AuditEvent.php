<?php

declare(strict_types=1);

namespace UniversalAgentOS\DTO;

/**
 * Immutable hash-chained audit entry appended monotonically to .agent-os/audit/runs/<run_id>.jsonl.
 */
readonly class AuditEvent
{
    /**
     * @param array<string, mixed> $payload
     */
    public function __construct(
        public string $runId,
        public int $seq,
        public string $prevHash,
        public string $entryHash,
        public string $timestampUtc,
        public string $eventType,
        public array $payload,
        public ?string $idempotencyKey = null
    ) {
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $record = [
            'run_id' => $this->runId,
            'seq' => $this->seq,
            'prev_hash' => $this->prevHash,
            'entry_hash' => $this->entryHash,
            'timestamp_utc' => $this->timestampUtc,
            'event_type' => $this->eventType,
            'payload' => $this->payload,
        ];

        if ($this->idempotencyKey !== null) {
            $record['idempotency_key'] = $this->idempotencyKey;
        }

        return $record;
    }
}
