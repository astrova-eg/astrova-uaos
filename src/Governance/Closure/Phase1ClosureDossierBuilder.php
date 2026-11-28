<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Closure;

use UniversalAgentOS\DTO\JsonObjectMap;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Assembles canonical Section 27 Criteria 1-12, Assurance Items 1-11, and --no-dev/Gate 6 closure manifest (REM-G-03).
 */
final class Phase1ClosureDossierBuilder
{
    public const REQUIRED_CRITERIA_COUNT = 12;
    public const REQUIRED_ASSURANCE_ITEMS_COUNT = 11;

    public function __construct(private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec())
    {
    }

    /**
     * @param array<int, array<string, mixed>> $section27Criteria
     * @param array<int, array<string, mixed>> $assuranceItems
     * @param array<string, array<string, mixed>> $productionGates
     * @return array<string, mixed>
     */
    public function build(array $section27Criteria, array $assuranceItems, array $productionGates): array
    {
        $crit = $this->validateEntries($section27Criteria, self::REQUIRED_CRITERIA_COUNT, 'Section 27 Criterion', 'criterion_id');
        $items = $this->validateEntries($assuranceItems, self::REQUIRED_ASSURANCE_ITEMS_COUNT, 'Assurance Evidence Item', 'item_id');
        $gatesObj = [];

        for ($g = 1; $g <= 6; $g++) {
            $key = "gate_{$g}";
            $gate = $productionGates[$key] ?? null;
            if (!is_array($gate) || ($gate['status'] ?? '') !== 'PASS') {
                $status = is_array($gate) ? (string)($gate['status'] ?? 'MISSING') : 'MISSING';
                throw new GovernanceViolationException("Production-independence Gate {$g} incomplete (status={$status}) [BLOCKED].");
            }
            if (empty($gate['evidence_sha256']) || preg_match('/^[0-9a-f]{64}$/', (string)$gate['evidence_sha256']) !== 1) {
                throw new GovernanceViolationException("Production-independence Gate {$g} missing verified SHA-256 digest.");
            }
            $gatesObj[$key] = new JsonObjectMap(['status' => 'PASS', 'evidence_sha256' => (string)$gate['evidence_sha256']]);
        }

        $canonPayload = [
            'schema_version' => '1.0',
            'section27_criteria' => array_map(static fn (array $row): JsonObjectMap => new JsonObjectMap($row), $crit),
            'assurance_items' => array_map(static fn (array $row): JsonObjectMap => new JsonObjectMap($row), $items),
            'production_gates' => new JsonObjectMap($gatesObj),
        ];
        $canon = $this->codec->encodeObjectMap($canonPayload);
        return [
            'schema_version' => '1.0',
            'section27_criteria' => $crit,
            'assurance_items' => $items,
            'production_gates' => $productionGates,
            'closure_manifest_sha256' => hash('sha256', $canon),
        ];
    }

    /**
     * @param array<int, array<string, mixed>> $entries
     * @return array<int, array<string, mixed>>
     */
    private function validateEntries(array $entries, int $expectedCount, string $label, string $idField): array
    {
        if (count($entries) !== $expectedCount) {
            throw new GovernanceViolationException("{$label} count mismatch: expected {$expectedCount}, got " . count($entries) . '.');
        }
        $normalized = [];
        foreach ($entries as $idx => $e) {
            $id = (string)($e[$idField] ?? ($idx + 1));
            if (($e['status'] ?? '') !== 'PASS' || ((int)($e['skipped'] ?? 0)) > 0 || ((int)($e['failed'] ?? 0)) > 0) {
                throw new GovernanceViolationException("{$label} '{$id}' failed, skipped, or incomplete [BLOCKED].");
            }
            $digest = (string)($e['evidence_sha256'] ?? '');
            if (preg_match('/^[0-9a-f]{64}$/', $digest) !== 1) {
                throw new GovernanceViolationException("{$label} '{$id}' missing valid SHA-256 evidence digest.");
            }
            $normalized[] = [$idField => $id, 'status' => 'PASS', 'evidence_sha256' => $digest];
        }
        return $normalized;
    }
}
