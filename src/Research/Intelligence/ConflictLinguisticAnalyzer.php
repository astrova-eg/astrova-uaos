<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Models\ConflictRecord;
use UniversalAgentOS\Research\Models\ExtractedClaim;

/**
 * Deterministic linguistic and contextual contradiction classifier for ConflictDetector.
 */
final class ConflictLinguisticAnalyzer
{
    private const CRITICAL_KEYWORDS = [
        'security', 'vulnerability', 'cve', 'crypto', 'encryption',
        'auth', 'authorization', 'token', 'tenant_id', 'isolation',
        'sandbox', 'secret', 'password', 'permission', 'firewall',
    ];

    private const OPPOSITION_PAIRS = [
        ['deprecated', 'supported'],
        ['removed', 'available'],
        ['unsafe', 'safe'],
        ['insecure', 'secure'],
        ['vulnerable', 'not affected'],
        ['true', 'false'],
        ['enabled', 'disabled'],
        ['required', 'optional'],
        ['prohibited', 'allowed'],
        ['incompatible', 'compatible'],
        ['thread-safe', 'not thread-safe'],
    ];

    private const STOP_WORDS = ['the', 'is', 'in', 'and', 'or', 'for', 'to', 'a', 'an', 'with', 'by', 'of', 'on', 'not'];

    /**
     * @param array<string, mixed> $contextA
     * @param array<string, mixed> $contextB
     */
    public function classifyContradictionType(
        ExtractedClaim $claimA,
        ExtractedClaim $claimB,
        array $contextA,
        array $contextB
    ): string {
        if (!empty($claimA->applicableVersions) && !empty($claimB->applicableVersions)) {
            if (empty(array_intersect($claimA->applicableVersions, $claimB->applicableVersions))) {
                return ConflictRecord::TYPE_VERSION_DIVERGENCE;
            }
        }
        $envA = $contextA['environment'] ?? $contextA['os'] ?? null;
        $envB = $contextB['environment'] ?? $contextB['os'] ?? null;
        if ($envA !== null && $envB !== null && strtolower((string)$envA) !== strtolower((string)$envB)) {
            return ConflictRecord::TYPE_CONTEXT_DISCREPANCY;
        }
        $dateA = $contextA['published_at'] ?? $contextA['date'] ?? null;
        $dateB = $contextB['published_at'] ?? $contextB['date'] ?? null;
        if ($dateA !== null && $dateB !== null && abs((int)substr((string)$dateA, 0, 4) - (int)substr((string)$dateB, 0, 4)) >= 2) {
            return ConflictRecord::TYPE_TEMPORAL_INVALIDATION;
        }
        return ConflictRecord::TYPE_TRUE_TECHNICAL_CONTRADICTION;
    }

    public function hasSemanticOpposition(string $statementA, string $statementB): bool
    {
        $sa = strtolower($statementA);
        $sb = strtolower($statementB);
        foreach (self::OPPOSITION_PAIRS as [$word1, $word2]) {
            if ((str_contains($sa, $word1) && str_contains($sb, $word2))
                || (str_contains($sa, $word2) && str_contains($sb, $word1))) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array<string, mixed> $contextA
     * @param array<string, mixed> $contextB
     */
    public function extractSharedSubject(
        ExtractedClaim $claimA,
        ExtractedClaim $claimB,
        array $contextA,
        array $contextB
    ): ?string {
        if (!empty($contextA['subject']) && !empty($contextB['subject'])
            && strtolower((string)$contextA['subject']) === strtolower((string)$contextB['subject'])) {
            return (string)$contextA['subject'];
        }
        $wordsA = array_diff(preg_split('/[\s,\.\(\)]+/', strtolower($claimA->statement), -1, PREG_SPLIT_NO_EMPTY) ?: [], self::STOP_WORDS);
        $wordsB = array_diff(preg_split('/[\s,\.\(\)]+/', strtolower($claimB->statement), -1, PREG_SPLIT_NO_EMPTY) ?: [], self::STOP_WORDS);
        $common = array_intersect($wordsA, $wordsB);
        return count($common) >= 1 ? implode(' ', array_slice(array_values($common), 0, 3)) : null;
    }

    public function isCriticalSubject(string $subject, string $statementA, string $statementB): bool
    {
        $haystack = strtolower("{$subject} {$statementA} {$statementB}");
        foreach (self::CRITICAL_KEYWORDS as $kw) {
            if (str_contains($haystack, $kw)) {
                return true;
            }
        }
        return false;
    }
}
