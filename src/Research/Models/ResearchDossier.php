<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Models;

use InvalidArgumentException;
use JsonSerializable;

/**
 * Immutable, cryptographically sealed Research Dossier with optional reproducibility manifest (REM-D-01).
 */
readonly class ResearchDossier implements JsonSerializable
{
    public const GATE_STATUS_PASSED = 'PASSED';
    public const GATE_STATUS_BLOCKED = 'BLOCKED';
    public const GATE_STATUS_EXEMPT = 'EXEMPT';
    public const VALID_GATE_STATUSES = [self::GATE_STATUS_PASSED, self::GATE_STATUS_BLOCKED, self::GATE_STATUS_EXEMPT];

    /**
     * @param array<int, array<string, mixed>> $sourcesConsulted
     * @param array<int, ExtractedClaim> $claims
     * @param array<int, array<string, mixed>> $conflictsDetected
     * @param array<int, array<string, mixed>> $comparisonMatrices
     * @param array<int, array<string, mixed>> $securityFindings
     * @param array<int, array<string, mixed>> $recommendations
     * @param array<string, mixed> $reproducibilityManifest
     */
    public function __construct(
        public string $dossierId,
        public string $taskId,
        public string $projectIdentity,
        public string $researchDepth,
        public string $researchedAt,
        public ?string $expiresAt = null,
        public array $sourcesConsulted = [],
        public array $claims = [],
        public array $conflictsDetected = [],
        public array $comparisonMatrices = [],
        public array $securityFindings = [],
        public array $recommendations = [],
        public string $gate0Status = self::GATE_STATUS_BLOCKED,
        public string $dossierHash = '',
        public array $reproducibilityManifest = []
    ) {
        if (trim($this->dossierId) === '' || trim($this->taskId) === '') {
            throw new InvalidArgumentException('dossierId and taskId cannot be empty.');
        }
        if (!in_array($this->researchDepth, DepthProfile::VALID_LEVELS, true)) {
            throw new InvalidArgumentException("Invalid researchDepth '{$this->researchDepth}'.");
        }
        if (!in_array($this->gate0Status, self::VALID_GATE_STATUSES, true)) {
            throw new InvalidArgumentException("Invalid gate0Status '{$this->gate0Status}'.");
        }
        TimestampValidator::assertValid($this->researchedAt, 'researchedAt');
        if ($this->expiresAt !== null && $this->expiresAt !== '') {
            TimestampValidator::assertValid($this->expiresAt, 'expiresAt');
        }
        foreach ($this->claims as $idx => $claim) {
            if (!$claim instanceof ExtractedClaim) {
                throw new InvalidArgumentException("Claim at index {$idx} must be ExtractedClaim.");
            }
        }
    }

    public function computeHash(): string
    {
        $payload = [
            'dossier_id' => $this->dossierId, 'task_id' => $this->taskId, 'project_identity' => $this->projectIdentity,
            'research_depth' => $this->researchDepth, 'researched_at' => $this->researchedAt, 'expires_at' => $this->expiresAt,
            'sources_consulted' => $this->sourcesConsulted, 'claims' => array_map(static fn (ExtractedClaim $c): array => $c->toArray(), $this->claims),
            'conflicts_detected' => $this->conflictsDetected, 'comparison_matrices' => $this->comparisonMatrices,
            'security_findings' => $this->securityFindings, 'recommendations' => $this->recommendations, 'gate_0_status' => $this->gate0Status,
        ];
        if ($this->reproducibilityManifest !== []) {
            $payload['reproducibility_manifest'] = $this->reproducibilityManifest;
        }
        return DossierIntegrityCodec::computeHash($payload);
    }

    public function isSealed(): bool { return $this->dossierHash !== ''; }
    public function verifyIntegrity(): bool { return $this->isSealed() && hash_equals($this->computeHash(), $this->dossierHash); }

    public function seal(): self
    {
        return new self($this->dossierId, $this->taskId, $this->projectIdentity, $this->researchDepth, $this->researchedAt, $this->expiresAt, $this->sourcesConsulted, $this->claims, $this->conflictsDetected, $this->comparisonMatrices, $this->securityFindings, $this->recommendations, $this->gate0Status, $this->computeHash(), $this->reproducibilityManifest);
    }

    public function withGate0Status(string $status): self
    {
        return new self($this->dossierId, $this->taskId, $this->projectIdentity, $this->researchDepth, $this->researchedAt, $this->expiresAt, $this->sourcesConsulted, $this->claims, $this->conflictsDetected, $this->comparisonMatrices, $this->securityFindings, $this->recommendations, $status, $this->dossierHash, $this->reproducibilityManifest);
    }

    public function hasCriticalConflicts(): bool
    {
        foreach ($this->conflictsDetected as $c) {
            if (in_array($c['resolution_status'] ?? '', ['ESCALATED', 'UNRESOLVED'], true)) { return true; }
        }
        foreach ($this->claims as $claim) {
            if ($claim->hasDispute()) { return true; }
        }
        return false;
    }

    public function isExpired(?int $currentTime = null): bool
    {
        if ($this->expiresAt === null || $this->expiresAt === '') { return false; }
        $ts = TimestampValidator::toTimestamp($this->expiresAt);
        return $ts === null || ($currentTime ?? time()) > $ts;
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        $arr = [
            'dossier_id' => $this->dossierId, 'task_id' => $this->taskId, 'project_identity' => $this->projectIdentity,
            'research_depth' => $this->researchDepth, 'researched_at' => $this->researchedAt, 'expires_at' => $this->expiresAt,
            'sources_consulted' => $this->sourcesConsulted, 'claims' => array_map(static fn (ExtractedClaim $c): array => $c->toArray(), $this->claims),
            'conflicts_detected' => $this->conflictsDetected, 'comparison_matrices' => $this->comparisonMatrices,
            'security_findings' => $this->securityFindings, 'recommendations' => $this->recommendations,
            'gate_0_status' => $this->gate0Status, 'dossier_hash' => $this->dossierHash,
        ];
        if ($this->reproducibilityManifest !== []) { $arr['reproducibility_manifest'] = $this->reproducibilityManifest; }
        return $arr;
    }

    /** @param array<string, mixed> $data */
    public static function fromArray(array $data): self
    {
        if (!isset($data['dossier_id'], $data['task_id']) || !is_string($data['dossier_id']) || !is_string($data['task_id'])) {
            throw new InvalidArgumentException("Missing or invalid 'dossier_id'/'task_id' in ResearchDossier data.");
        }
        $inst = new self(
            $data['dossier_id'], $data['task_id'], (string)($data['project_identity'] ?? ''), (string)($data['research_depth'] ?? DepthProfile::LEVEL_L1),
            isset($data['researched_at']) && is_string($data['researched_at']) ? $data['researched_at'] : gmdate('Y-m-d\TH:i:s\Z'),
            isset($data['expires_at']) && $data['expires_at'] !== null ? (string)$data['expires_at'] : null,
            (array)($data['sources_consulted'] ?? []), DossierIntegrityCodec::hydrateClaims((array)($data['claims'] ?? [])),
            (array)($data['conflicts_detected'] ?? []), (array)($data['comparison_matrices'] ?? []),
            (array)($data['security_findings'] ?? []), (array)($data['recommendations'] ?? []),
            (string)($data['gate_0_status'] ?? self::GATE_STATUS_BLOCKED), (string)($data['dossier_hash'] ?? ''), (array)($data['reproducibility_manifest'] ?? [])
        );
        if ($inst->isSealed() && !$inst->verifyIntegrity()) { throw new InvalidArgumentException("ResearchDossier integrity hash verification failed for '{$inst->dossierHash}'."); }
        return $inst;
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array { return $this->toArray(); }
}
