<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Contracts\VersionEvaluatorInterface;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Models\VersionEvaluationResult;

/**
 * Deterministic version compatibility & non-speculative version match engine (zero 0.50 default) (REM-D-01).
 */
class VersionIntelligenceEngine implements VersionEvaluatorInterface
{
    public const SEMVER_PARSER_VERSION = '2.0.0';

    public function __construct(private readonly VersionSchemeParser $parser = new VersionSchemeParser())
    {
    }

    public function evaluateVersion(string $version, ?SourceDefinition $source = null, array $context = []): VersionEvaluationResult
    {
        $vTrim = trim($version);
        $scheme = $this->detectScheme($vTrim);
        $parsed = $this->parser->parseVersion($vTrim, $scheme);
        $reasons = [];

        if ($scheme === VersionEvaluationResult::SCHEME_UNKNOWN) {
            return new VersionEvaluationResult($version, $scheme, VersionEvaluationResult::STATE_UNKNOWN, false, true, [], [], ["Unrecognized version pattern '{$version}'. Handled safely as unclassified."]);
        }
        $eol = (array)($context['eol_versions'] ?? []);
        $dep = (array)($context['deprecated_versions'] ?? []);
        $target = $context['target_version'] ?? null;
        $state = VersionEvaluationResult::STATE_ACTIVE;
        $isOutdated = false;
        $isSupported = true;

        if (in_array($vTrim, $eol, true)) {
            [$state, $isSupported, $isOutdated] = [VersionEvaluationResult::STATE_END_OF_LIFE, false, true];
            $reasons[] = "Version '{$vTrim}' is explicitly marked End-of-Life (EOL).";
        } elseif (in_array($vTrim, $dep, true)) {
            [$state, $isOutdated] = [VersionEvaluationResult::STATE_DEPRECATED, true];
            $reasons[] = "Version '{$vTrim}' is marked deprecated.";
        }
        if (is_string($target) && trim($target) !== '') {
            $cmp = $this->compare($vTrim, trim($target));
            if ($cmp < 0) { $isOutdated = true; $reasons[] = "Version '{$vTrim}' is older than target reference '{$target}'."; }
            elseif ($cmp > 0) { $reasons[] = "Version '{$vTrim}' is newer than target reference '{$target}'."; }
            else { $reasons[] = "Version '{$vTrim}' exactly matches target reference."; }
        }
        return new VersionEvaluationResult($version, $scheme, $state, $isOutdated, $isSupported, $parsed, ['scheme' => $scheme, 'parsed' => $parsed, 'source_id' => $source?->sourceId, 'supported_range' => $context['supported_range'] ?? null], $reasons);
    }

    public function detectScheme(string $version): string { return $this->parser->detectScheme($version); }

    public function compare(string $v1, string $v2): int
    {
        [$a, $b] = [ltrim(trim($v1), 'vV'), ltrim(trim($v2), 'vV')];
        if ($a === $b) { return 0; }
        [$s1, $s2] = [$this->detectScheme($a), $this->detectScheme($b)];
        if ($s1 === VersionEvaluationResult::SCHEME_ORDINAL && $s2 === VersionEvaluationResult::SCHEME_ORDINAL) {
            return (int)$a <=> (int)$b;
        }
        return version_compare($a, $b);
    }

    /**
     * Exact Section 18.1 non-speculative version match (returns 0.00 VERSION_UNSPECIFIED instead of 0.50).
     * @param array<int, string> $applicableVersions
     * @param array<string, mixed> $context
     * @return array{score: float, code: string}
     */
    public function scoreClaimVersionMatch(array $applicableVersions, array $context = []): array
    {
        if (isset($context['version_match']) && is_numeric($context['version_match'])) {
            $v = max(0.0, min(1.0, (float)$context['version_match']));
            return ['score' => $v, 'code' => $v > 0.0 ? 'CONTEXT_VERSION_MATCH' : 'STATUS_VERSION_MISMATCH'];
        }
        if ($applicableVersions === []) {
            return ['score' => 0.00, 'code' => 'VERSION_UNSPECIFIED'];
        }
        $eol = array_map('trim', (array)($context['eol_versions'] ?? []));
        $target = isset($context['target_version']) && is_string($context['target_version']) ? trim($context['target_version']) : '';
        foreach ($applicableVersions as $ver) {
            if (in_array(trim($ver), $eol, true)) { return ['score' => 0.00, 'code' => 'STATUS_VERSION_MISMATCH']; }
        }
        if ($target !== '' && !in_array($target, array_map('trim', $applicableVersions), true)) {
            return ['score' => 0.00, 'code' => 'STATUS_VERSION_MISMATCH'];
        }
        return ['score' => 1.00, 'code' => 'VERSION_MATCH'];
    }
}
