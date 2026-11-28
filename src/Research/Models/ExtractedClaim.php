<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Models;

use InvalidArgumentException;
use JsonSerializable;

/**
 * Immutable technical claim VO encapsulating status, confidence, versions, and provenance (REM-D-01).
 */
readonly class ExtractedClaim implements JsonSerializable
{
    public const STATUS_VERIFIED_AUTHORITATIVE = 'VERIFIED_AUTHORITATIVE';
    public const STATUS_CORROBORATED_PRACTICE = 'CORROBORATED_PRACTICE';
    public const STATUS_UNRESOLVED_DISPUTE = 'UNRESOLVED_DISPUTE';
    public const STATUS_VERSION_MISMATCH = 'VERSION_MISMATCH';
    public const STATUS_OUTDATED_SUPERSEDED = 'OUTDATED_SUPERSEDED';
    public const STATUS_UNVERIFIED_SPECULATION = 'UNVERIFIED_SPECULATION';
    public const STATUS_EVIDENCE_VERIFIED = 'EVIDENCE VERIFIED';
    public const STATUS_EVIDENCE_VERIFIED_UNDERSCORE = 'EVIDENCE_VERIFIED';

    public const VALID_STATUSES = [
        self::STATUS_VERIFIED_AUTHORITATIVE, self::STATUS_CORROBORATED_PRACTICE,
        self::STATUS_UNRESOLVED_DISPUTE, self::STATUS_VERSION_MISMATCH,
        self::STATUS_OUTDATED_SUPERSEDED, self::STATUS_UNVERIFIED_SPECULATION,
        self::STATUS_EVIDENCE_VERIFIED, self::STATUS_EVIDENCE_VERIFIED_UNDERSCORE,
    ];

    /** @param array<int, string> $applicableVersions @param array<int, array<string, string>> $citations */
    public function __construct(
        public string $claimId,
        public string $statement,
        public string $status,
        public float $confidenceScore,
        public array $applicableVersions = [],
        public array $citations = []
    ) {
        if (trim($this->claimId) === '' || trim($this->statement) === '') {
            throw new InvalidArgumentException('claimId and statement cannot be empty.');
        }
        if (!in_array($this->status, self::VALID_STATUSES, true)) {
            throw new InvalidArgumentException("Invalid claim status '{$this->status}'.");
        }
        if ($this->confidenceScore < 0.0 || $this->confidenceScore > 1.0) {
            throw new InvalidArgumentException("confidenceScore must be within [0.0, 1.0], got {$this->confidenceScore}");
        }
        foreach ($this->citations as $idx => $c) {
            if (!is_array($c)) { throw new InvalidArgumentException("Citation at index {$idx} must be array."); }
            foreach (['source_id', 'content_hash', 'quote_segment'] as $f) {
                if (!isset($c[$f]) || !is_string($c[$f]) || trim($c[$f]) === '') {
                    throw new InvalidArgumentException("Citation {$idx} missing non-empty '{$f}'.");
                }
            }
        }
    }

    public function isHighConfidence(): bool { return $this->confidenceScore >= 0.85; }

    public function isAuthoritative(): bool
    {
        return in_array($this->status, [self::STATUS_VERIFIED_AUTHORITATIVE, self::STATUS_EVIDENCE_VERIFIED, self::STATUS_EVIDENCE_VERIFIED_UNDERSCORE], true);
    }

    public function hasDispute(): bool { return $this->status === self::STATUS_UNRESOLVED_DISPUTE; }

    public function withConfidenceScore(float $newScore): self
    {
        return new self($this->claimId, $this->statement, $this->status, $newScore, $this->applicableVersions, $this->citations);
    }

    public function withStatus(string $newStatus): self
    {
        return new self($this->claimId, $this->statement, $newStatus, $this->confidenceScore, $this->applicableVersions, $this->citations);
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return ['claim_id' => $this->claimId, 'statement' => $this->statement, 'status' => $this->status, 'confidence_score' => $this->confidenceScore, 'applicable_versions' => $this->applicableVersions, 'citations' => $this->citations];
    }

    /** @param array<string, mixed> $data */
    public static function fromArray(array $data): self
    {
        if (!isset($data['claim_id'], $data['statement'], $data['status']) || !is_string($data['claim_id']) || !is_string($data['statement']) || !is_string($data['status']) || !isset($data['confidence_score']) || !is_numeric($data['confidence_score'])) {
            throw new InvalidArgumentException('Malformed ExtractedClaim payload.');
        }
        return new self($data['claim_id'], $data['statement'], $data['status'], (float)$data['confidence_score'], (array)($data['applicable_versions'] ?? []), (array)($data['citations'] ?? []));
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array { return $this->toArray(); }
}
