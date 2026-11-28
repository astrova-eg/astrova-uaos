<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Models;

use InvalidArgumentException;
use JsonSerializable;

/**
 * Outcome value object of Gate 0 Research Clearance verification (REM-D-01).
 */
readonly class Gate0ClearanceResult implements JsonSerializable
{
    public const STATUS_PASSED = 'PASSED';
    public const STATUS_BLOCKED = 'BLOCKED';
    public const STATUS_EXEMPT = 'EXEMPT';
    public const VALID_STATUSES = [self::STATUS_PASSED, self::STATUS_BLOCKED, self::STATUS_EXEMPT];

    public const CONDITION_CLEARED = 'CLEARED';
    public const CONDITION_EXEMPT_L0 = 'EXEMPT_L0';
    public const CONDITION_UNAVAILABLE_DEPENDENCY = 'UNAVAILABLE_DEPENDENCY';
    public const CONDITION_CRITICAL_CONTRADICTION = 'CRITICAL_CONTRADICTION';
    public const CONDITION_SECURITY_HOLD = 'SECURITY_HOLD';
    public const CONDITION_VERSION_MISMATCH = 'VERSION_MISMATCH';
    public const CONDITION_QUORUM_UNSATISFIED = 'QUORUM_UNSATISFIED';
    public const CONDITION_ACCEPTED_RISK = 'ACCEPTED_RISK';

    /** @param array<int, string> $violations @param array<string, mixed> $auditDetails */
    public function __construct(
        public string $status,
        public string $taskId,
        public string $reason,
        public ?string $dossierId = null,
        public ?string $dossierHash = null,
        public array $violations = [],
        public string $operationalCondition = self::CONDITION_CLEARED,
        public string $evaluatedAt = '',
        public array $auditDetails = []
    ) {
        if (!in_array($this->status, self::VALID_STATUSES, true)) {
            throw new InvalidArgumentException("Invalid Gate 0 clearance status '{$this->status}'.");
        }
        if (trim($this->taskId) === '') {
            throw new InvalidArgumentException('taskId cannot be empty.');
        }
        if ($this->status === self::STATUS_PASSED && ($this->dossierId === null || trim($this->dossierId) === '' || $this->dossierHash === null || trim($this->dossierHash) === '')) {
            throw new InvalidArgumentException('dossierId and dossierHash are required when Gate 0 PASSED.');
        }
        if ($this->evaluatedAt !== '') {
            TimestampValidator::assertValid($this->evaluatedAt, 'evaluatedAt');
        }
    }

    /** @param array<string, mixed> $auditDetails */
    public static function passed(string $taskId, string $dossierId, string $dossierHash, string $reason = 'Gate 0 research clearance verified successfully.', array $auditDetails = []): self
    {
        return new self(self::STATUS_PASSED, $taskId, $reason, $dossierId, $dossierHash, [], self::CONDITION_CLEARED, gmdate('Y-m-d\TH:i:s\Z'), $auditDetails);
    }

    /** @param array<int, string> $violations @param array<string, mixed> $auditDetails */
    public static function blocked(string $taskId, string $reason, array $violations = [], ?string $dossierId = null, ?string $dossierHash = null, string $operationalCondition = self::CONDITION_QUORUM_UNSATISFIED, array $auditDetails = []): self
    {
        return new self(self::STATUS_BLOCKED, $taskId, $reason, $dossierId, $dossierHash, $violations, $operationalCondition, gmdate('Y-m-d\TH:i:s\Z'), $auditDetails);
    }

    /** @param array<string, mixed> $auditDetails */
    public static function exempt(string $taskId, string $reason = 'Task research depth L0 requires no external evidence.', ?string $dossierId = null, array $auditDetails = []): self
    {
        return new self(self::STATUS_EXEMPT, $taskId, $reason, $dossierId, null, [], self::CONDITION_EXEMPT_L0, gmdate('Y-m-d\TH:i:s\Z'), $auditDetails);
    }

    public function isCleared(): bool { return $this->status === self::STATUS_PASSED || $this->status === self::STATUS_EXEMPT; }
    public function isPassed(): bool { return $this->status === self::STATUS_PASSED; }
    public function isBlocked(): bool { return $this->status === self::STATUS_BLOCKED; }
    public function isExempt(): bool { return $this->status === self::STATUS_EXEMPT; }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return ['status' => $this->status, 'task_id' => $this->taskId, 'reason' => $this->reason, 'dossier_id' => $this->dossierId, 'dossier_hash' => $this->dossierHash, 'violations' => $this->violations, 'operational_condition' => $this->operationalCondition, 'evaluated_at' => $this->evaluatedAt !== '' ? $this->evaluatedAt : gmdate('Y-m-d\TH:i:s\Z'), 'audit_details' => $this->auditDetails];
    }

    /** @param array<string, mixed> $data */
    public static function fromArray(array $data): self
    {
        if (!isset($data['status'], $data['task_id'], $data['reason']) || !is_string($data['status']) || !is_string($data['task_id']) || !is_string($data['reason'])) {
            throw new InvalidArgumentException('Malformed Gate0ClearanceResult data.');
        }
        return new self($data['status'], $data['task_id'], $data['reason'], isset($data['dossier_id']) ? (string)$data['dossier_id'] : null, isset($data['dossier_hash']) ? (string)$data['dossier_hash'] : null, (array)($data['violations'] ?? []), (string)($data['operational_condition'] ?? self::CONDITION_CLEARED), (string)($data['evaluated_at'] ?? gmdate('Y-m-d\TH:i:s\Z')), (array)($data['audit_details'] ?? []));
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array { return $this->toArray(); }
}
