<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Engine;

use UniversalAgentOS\Research\Models\ComparisonReport;
use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\ExtractedClaim;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Research\Models\ResearchDossier;

/**
 * Evaluates Section 18.2 non-overridable boolean Gate 0 dossier verdict rules regardless of numeric averages (REM-D-01).
 */
final class Gate0VerdictEvaluator
{
    private const DEPTH_HIERARCHY = [
        DepthProfile::LEVEL_L0 => 0, DepthProfile::LEVEL_L1 => 1,
        DepthProfile::LEVEL_L2 => 2, DepthProfile::LEVEL_L3 => 3, DepthProfile::LEVEL_L4 => 4,
    ];

    /** @param array<int, string> $requiredDomains */
    public function evaluate(ResearchDossier $dossier, DepthProfile $requiredDepth, array $requiredDomains = []): Gate0ClearanceResult
    {
        $violations = [];
        $condition = Gate0ClearanceResult::CONDITION_CLEARED;

        if (!$dossier->isSealed() || !$dossier->verifyIntegrity()) {
            $violations[] = !$dossier->isSealed() ? 'Research dossier is not cryptographically sealed.' : 'Research dossier cryptographic integrity hash mismatch (tampered or corrupted).';
            $condition = Gate0ClearanceResult::CONDITION_SECURITY_HOLD;
        }
        if ($dossier->isExpired()) {
            $violations[] = 'Research dossier validity window has expired.';
            $condition = Gate0ClearanceResult::CONDITION_VERSION_MISMATCH;
        }
        if ((self::DEPTH_HIERARCHY[$dossier->researchDepth] ?? -1) < (self::DEPTH_HIERARCHY[$requiredDepth->level] ?? 1)) {
            $violations[] = "Dossier research depth ({$dossier->researchDepth}) does not satisfy required depth ({$requiredDepth->level}).";
            $condition = Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED;
        }
        $missingDom = $this->findMissingDomains($dossier->sourcesConsulted, $requiredDomains);
        if ($missingDom !== []) {
            $violations[] = 'Missing required domain coverage: ' . implode(', ', $missingDom);
            $condition = Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED;
        }

        $validSources = 0;
        foreach ($dossier->sourcesConsulted as $s) {
            $eligible = $s['is_eligible'] ?? true;
            $life = strtoupper((string)($s['lifecycle_state'] ?? 'ACTIVE'));
            $sid = (string)($s['source_id'] ?? 'unknown');
            if (!$eligible || $life === 'REVOKED' || $life === 'DEPRECATED') {
                $violations[] = "Source '{$sid}' is ineligible or revoked.";
                $condition = Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED;
            } else {
                $validSources++;
            }
        }
        if ($validSources < $requiredDepth->minSources) {
            $violations[] = "Insufficient source quorum: found {$validSources} eligible sources, required {$requiredDepth->minSources}.";
            $condition = Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED;
        }

        $this->checkClaims($dossier, $requiredDepth, $violations, $condition);
        $this->checkConflictsAndSecurity($dossier, $requiredDepth, $violations, $condition);

        if ($violations !== []) {
            return Gate0ClearanceResult::blocked($dossier->taskId, 'Gate 0 clearance blocked: ' . $violations[0], array_values(array_unique($violations)), $dossier->dossierId, $dossier->dossierHash, $condition, ['dossier_depth' => $dossier->researchDepth, 'required_depth' => $requiredDepth->level]);
        }
        return Gate0ClearanceResult::passed($dossier->taskId, $dossier->dossierId, $dossier->dossierHash, 'Gate 0 research clearance verified successfully.', ['dossier_depth' => $dossier->researchDepth, 'claims_count' => count($dossier->claims), 'sources_count' => count($dossier->sourcesConsulted)]);
    }

    /** @param array<int, string> $violations */
    private function checkClaims(ResearchDossier $dossier, DepthProfile $depth, array &$violations, string &$condition): void
    {
        if ($dossier->claims === [] && $depth->requiresExternalResearch()) {
            $violations[] = "No claims extracted in research dossier for depth {$depth->level}.";
            $condition = Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED;
        }
        foreach ($dossier->claims as $c) {
            if ($c->hasDispute()) { $violations[] = "Claim '{$c->claimId}' has an unresolved dispute."; $condition = Gate0ClearanceResult::CONDITION_CRITICAL_CONTRADICTION; }
            if ($c->status === ExtractedClaim::STATUS_VERSION_MISMATCH) { $violations[] = "Claim '{$c->claimId}' has unresolved version mismatch."; $condition = Gate0ClearanceResult::CONDITION_VERSION_MISMATCH; }
            if ($c->status === ExtractedClaim::STATUS_UNVERIFIED_SPECULATION && in_array($depth->level, ['L2', 'L3', 'L4'], true)) { $violations[] = "Claim '{$c->claimId}' is unverified speculation for {$depth->level}."; $condition = Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED; }
            if ($c->citations === []) { $violations[] = "Claim '{$c->claimId}' lacks verifiable citations."; $condition = Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED; }
        }
    }

    /** @param array<int, string> $violations */
    private function checkConflictsAndSecurity(ResearchDossier $dossier, DepthProfile $depth, array &$violations, string &$condition): void
    {
        if ($dossier->hasCriticalConflicts()) {
            $violations[] = 'Research dossier contains unresolved critical contradictions.';
            $condition = Gate0ClearanceResult::CONDITION_CRITICAL_CONTRADICTION;
        }
        foreach ($dossier->conflictsDetected as $c) {
            $resStatus = (string)($c['resolution_status'] ?? '');
            if (!empty($c['is_critical']) || !empty($c['blocks_gate_0']) || in_array($resStatus, ['UNRESOLVED_CRITICAL', 'ESCALATED'], true)) {
                $violations[] = 'Critical contradiction remains unresolved: ' . (string)($c['description'] ?? 'Conflict');
                $condition = Gate0ClearanceResult::CONDITION_CRITICAL_CONTRADICTION;
            }
        }
        if ($depth->requiresTradeoffMatrix) {
            if ($dossier->comparisonMatrices === []) {
                $violations[] = "Mandatory technology trade-off matrix missing for depth {$depth->level}.";
                $condition = Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED;
            } else {
                foreach ($dossier->comparisonMatrices as $m) {
                    if (($m['status'] ?? '') === ComparisonReport::STATUS_INSUFFICIENT_EVIDENCE) {
                        $violations[] = "Technology trade-off matrix for '" . (string)($m['domain'] ?? 'general') . "' has insufficient evidence.";
                        $condition = Gate0ClearanceResult::CONDITION_QUORUM_UNSATISFIED;
                    }
                }
            }
        }
        foreach ($dossier->securityFindings as $f) {
            $cvss = (float)($f['cvss'] ?? $f['cvss_score'] ?? 0.0);
            if ($cvss >= 7.0 || strtoupper((string)($f['status'] ?? '')) === 'CONFIRMED_VULNERABLE') {
                $violations[] = 'Unmitigated critical security vulnerability (' . (string)($f['cve_id'] ?? $f['id'] ?? 'CVE') . ", CVSS: {$cvss}) detected.";
                $condition = Gate0ClearanceResult::CONDITION_SECURITY_HOLD;
            }
        }
    }

    /** @param array<int, array<string, mixed>> $sources @param array<int, string> $required @return array<int, string> */
    private function findMissingDomains(array $sources, array $required): array
    {
        if ($required === []) { return []; }
        $covered = [];
        foreach ($sources as $s) {
            if (($s['is_eligible'] ?? true) && !in_array(strtoupper((string)($s['lifecycle_state'] ?? 'ACTIVE')), ['REVOKED', 'DEPRECATED'], true)) {
                foreach ((array)($s['domains'] ?? []) as $d) { $covered[strtoupper((string)$d)] = true; }
            }
        }
        return array_values(array_filter(array_map('strtoupper', $required), static fn (string $d): bool => !isset($covered[$d])));
    }
}
