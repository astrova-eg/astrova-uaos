<?php

declare(strict_types=1);

namespace UniversalAgentOS\Audit;

use stdClass;
use UniversalAgentOS\DTO\AuditEvent;
use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Deterministic SHA-256 hash-chain event builder using CanonicalJsonCodec and AuditSecretRedactor (REM-F-01).
 */
final class AuditEventHasher
{
    public const DOMAIN_PREFIX = "UAOS-AUDIT-EVENT-V1\n";
    public const GENESIS_PREV_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

    public function __construct(
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec(),
        private readonly AuditSecretRedactor $redactor = new AuditSecretRedactor()
    ) {
    }

    /**
     * @param array<string, mixed> $payload
     */
    public function buildEvent(
        string $runId,
        int $seq,
        string $prevHash,
        string $timestampUtc,
        string $eventType,
        array $payload,
        ?string $idempotencyKey = null
    ): AuditEvent {
        $cleanPayload = $this->redactor->sanitizeAssoc($payload);
        $entryHash = $this->computeEntryHash(
            $runId,
            $seq,
            $prevHash,
            $timestampUtc,
            $eventType,
            $cleanPayload,
            $idempotencyKey
        );
        return new AuditEvent($runId, $seq, $prevHash, $entryHash, $timestampUtc, $eventType, $cleanPayload, $idempotencyKey);
    }

    /**
     * @param array<string, mixed> $sanitizedPayload
     */
    public function computeEntryHash(
        string $runId,
        int $seq,
        string $prevHash,
        string $timestampUtc,
        string $eventType,
        array $sanitizedPayload,
        ?string $idempotencyKey = null
    ): string {
        $record = [
            'run_id' => $runId,
            'seq' => $seq,
            'prev_hash' => $prevHash,
            'timestamp_utc' => $timestampUtc,
            'event_type' => $eventType,
            'payload' => $this->toCanonicalValue($sanitizedPayload),
        ];
        if ($idempotencyKey !== null) {
            $record['idempotency_key'] = $idempotencyKey;
        }
        return hash('sha256', self::DOMAIN_PREFIX . $this->codec->encodeObjectMap($record));
    }

    public function encodeEventLine(AuditEvent $event): string
    {
        $map = [
            'run_id' => $event->runId,
            'seq' => $event->seq,
            'prev_hash' => $event->prevHash,
            'entry_hash' => $event->entryHash,
            'timestamp_utc' => $event->timestampUtc,
            'event_type' => $event->eventType,
            'payload' => $this->toCanonicalValue($event->payload),
        ];
        if ($event->idempotencyKey !== null) {
            $map['idempotency_key'] = $event->idempotencyKey;
        }
        return $this->codec->encodeObjectMap($map);
    }

    public function sanitizeForAudit(mixed $data): mixed
    {
        return $this->redactor->sanitizeForAudit($data);
    }

    public function sanitizeString(string $input): string
    {
        return $this->redactor->sanitizeString($input);
    }

    private function toCanonicalValue(mixed $value): mixed
    {
        if (!is_array($value)) {
            return is_float($value) ? (string)$value : $value;
        }
        if ($value === []) {
            return new JsonObjectMap([]);
        }
        if (array_is_list($value)) {
            return array_map(fn (mixed $item): mixed => $this->toCanonicalValue($item), $value);
        }
        $obj = new stdClass();
        foreach ($value as $k => $v) {
            $obj->{(string)$k} = $this->toCanonicalValue($v);
        }
        return $obj;
    }
}
