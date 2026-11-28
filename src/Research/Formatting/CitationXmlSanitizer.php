<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Formatting;

use UniversalAgentOS\Research\Models\ExtractedClaim;

/**
 * XML fence breakout sanitizer and secondary Section 2.6 renderers for CitationFormatter.
 */
final class CitationXmlSanitizer
{
    public function sanitizeText(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public function formatStatusLabel(string $status): string
    {
        return match ($status) {
            ExtractedClaim::STATUS_VERIFIED_AUTHORITATIVE => 'VERIFIED_FACT',
            ExtractedClaim::STATUS_CORROBORATED_PRACTICE => 'SOURCED_CLAIM',
            ExtractedClaim::STATUS_UNVERIFIED_SPECULATION => 'ASSUMPTION',
            ExtractedClaim::STATUS_UNRESOLVED_DISPUTE => 'DISPUTED',
            ExtractedClaim::STATUS_VERSION_MISMATCH => 'VERSION_MISMATCH',
            ExtractedClaim::STATUS_OUTDATED_SUPERSEDED => 'OUTDATED',
            default => 'CLAIM',
        };
    }

    /**
     * @param array<int, array<string, mixed>> $matrices
     */
    public function formatComparisonSection(array $matrices): string
    {
        $lines = ['## Technology Trade-Off Matrix Summary:'];
        foreach ($matrices as $matrix) {
            $candidates = implode(' vs ', array_map([$this, 'sanitizeText'], (array)($matrix['candidates'] ?? [])));
            $rec = (array)($matrix['recommendation'] ?? []);
            $recName = $this->sanitizeText((string)($rec['recommended_candidate'] ?? 'N/A'));
            $rationale = $this->sanitizeText((string)($rec['rationale'] ?? ''));
            $lines[] = "- Evaluated: `{$candidates}`";
            $lines[] = "  Authoritative Selection: `{$recName}` — {$rationale}";
        }
        return implode("\n", $lines) . "\n";
    }

    /**
     * @param array<int, array<string, mixed>> $findings
     */
    public function formatSecurityFindingsSection(array $findings): string
    {
        $lines = ['## Security & Vulnerability Intelligence:'];
        foreach ($findings as $vuln) {
            $id = $this->sanitizeText((string)($vuln['cve_id'] ?? $vuln['id'] ?? 'SECURITY_FINDING'));
            $severity = $this->sanitizeText((string)($vuln['severity'] ?? 'UNKNOWN'));
            $summary = $this->sanitizeText((string)($vuln['summary'] ?? $vuln['description'] ?? ''));
            $lines[] = "- [{$id}] Severity: {$severity} — {$summary}";
        }
        return implode("\n", $lines) . "\n";
    }

    /**
     * @param array<int, string> $violations
     * @param array<int, array<string, mixed>> $conflicts
     */
    public function formatLimitationsSection(array $violations, array $conflicts): string
    {
        $lines = ['## Unresolved Limitations & Blocking Conditions:'];
        foreach ($violations as $v) {
            $lines[] = '- [VIOLATION] ' . $this->sanitizeText($v);
        }
        foreach ($conflicts as $c) {
            $lines[] = '- [CONFLICT] ' . $this->sanitizeText((string)($c['description'] ?? 'Contradiction detected'));
        }
        return implode("\n", $lines) . "\n";
    }
}
