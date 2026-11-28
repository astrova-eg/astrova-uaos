<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Models\VersionEvaluationResult;

/**
 * Parses SemVer, CalVer, Date, and Ordinal version strings cleanly for VersionIntelligenceEngine (REM-D-01).
 */
final class VersionSchemeParser
{
    public const SEMVER_REGEX = '/^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/';
    public const CALVER_REGEX = '/^v?(20\d{2})\.(0?[1-9]|1[0-2])(?:\.(0?[1-9]|[12]\d|3[01]))?$/';
    public const ORDINAL_REGEX = '/^v?([1-9]\d*)$/';
    public const DATE_REGEX = '/^(20\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/';

    public function detectScheme(string $version): string
    {
        $v = trim($version);
        if ($v === '') { return VersionEvaluationResult::SCHEME_UNKNOWN; }
        if (preg_match(self::SEMVER_REGEX, $v)) { return VersionEvaluationResult::SCHEME_SEMVER; }
        if (preg_match(self::CALVER_REGEX, $v)) { return VersionEvaluationResult::SCHEME_CALVER; }
        if (preg_match(self::DATE_REGEX, $v)) { return VersionEvaluationResult::SCHEME_DATE; }
        if (preg_match(self::ORDINAL_REGEX, $v)) { return VersionEvaluationResult::SCHEME_ORDINAL; }
        return VersionEvaluationResult::SCHEME_UNKNOWN;
    }

    /** @return array<string, mixed> */
    public function parseVersion(string $version, string $scheme): array
    {
        $v = trim($version);
        if ($scheme === VersionEvaluationResult::SCHEME_SEMVER && preg_match(self::SEMVER_REGEX, $v, $m)) {
            return ['major' => (int)$m[1], 'minor' => (int)$m[2], 'patch' => (int)$m[3], 'prerelease' => $m[4] ?? null, 'build' => $m[5] ?? null];
        }
        if ($scheme === VersionEvaluationResult::SCHEME_CALVER && preg_match(self::CALVER_REGEX, $v, $m)) {
            return ['year' => (int)$m[1], 'month' => (int)$m[2], 'day' => isset($m[3]) ? (int)$m[3] : null];
        }
        if ($scheme === VersionEvaluationResult::SCHEME_ORDINAL && preg_match(self::ORDINAL_REGEX, $v, $m)) {
            return ['ordinal' => (int)$m[1]];
        }
        return ['raw' => $version];
    }
}
