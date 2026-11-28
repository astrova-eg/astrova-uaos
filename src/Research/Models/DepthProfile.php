<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Models;

use InvalidArgumentException;
use JsonSerializable;

/**
 * Calibrated research depth profile (L0 to L4) defining source quorums, budgets, and audit requirements (REM-D-01).
 */
readonly class DepthProfile implements JsonSerializable
{
    public const LEVEL_L0 = 'L0';
    public const LEVEL_L1 = 'L1';
    public const LEVEL_L2 = 'L2';
    public const LEVEL_L3 = 'L3';
    public const LEVEL_L4 = 'L4';
    public const VALID_LEVELS = [self::LEVEL_L0, self::LEVEL_L1, self::LEVEL_L2, self::LEVEL_L3, self::LEVEL_L4];

    private const PRESETS = [
        self::LEVEL_L0 => [0, 0, 0, 0, 0.0, false, false, 'Level 0: No external research. Local codebase only.'],
        self::LEVEL_L1 => [1, 1, 5, 500, 0.5, false, false, 'Level 1: Basic verification against single official source.'],
        self::LEVEL_L2 => [2, 3, 15, 1500, 1.5, false, false, 'Level 2: Standard research across official documentation and release notes.'],
        self::LEVEL_L3 => [3, 8, 45, 3500, 4.0, true, false, 'Level 3: Deep architectural research with structured trade-off evaluation.'],
        self::LEVEL_L4 => [4, 15, 90, 6000, 8.0, true, true, 'Level 4: Critical research with mandatory vulnerability audit and conflict resolution.'],
    ];

    public function __construct(
        public string $level,
        public int $minSources = 0,
        public int $maxQueries = 0,
        public int $maxExecutionTimeoutSeconds = 0,
        public int $maxContextTokens = 0,
        public float $maxDownloadMb = 0.0,
        public bool $requiresTradeoffMatrix = false,
        public bool $requiresConflictAudit = false,
        public string $rationale = ''
    ) {
        if (!in_array($this->level, self::VALID_LEVELS, true)) {
            throw new InvalidArgumentException("Invalid research depth level '{$this->level}'.");
        }
        if ($this->minSources < 0 || $this->maxQueries < 0 || $this->maxExecutionTimeoutSeconds < 0 || $this->maxContextTokens < 0 || $this->maxDownloadMb < 0.0) {
            throw new InvalidArgumentException('DepthProfile budgets and quorums must be non-negative.');
        }
    }

    public static function forLevel(string $level, string $rationale = ''): self
    {
        $p = self::PRESETS[$level] ?? throw new InvalidArgumentException("Invalid research depth level '{$level}'.");
        return new self($level, $p[0], $p[1], $p[2], $p[3], $p[4], $p[5], $p[6], $rationale !== '' ? $rationale : $p[7]);
    }

    public static function l0(string $rationale = ''): self { return self::forLevel(self::LEVEL_L0, $rationale); }
    public static function l1(string $rationale = ''): self { return self::forLevel(self::LEVEL_L1, $rationale); }
    public static function l2(string $rationale = ''): self { return self::forLevel(self::LEVEL_L2, $rationale); }
    public static function l3(string $rationale = ''): self { return self::forLevel(self::LEVEL_L3, $rationale); }
    public static function l4(string $rationale = ''): self { return self::forLevel(self::LEVEL_L4, $rationale); }
    public function requiresExternalResearch(): bool { return $this->level !== self::LEVEL_L0; }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        return ['level' => $this->level, 'min_sources' => $this->minSources, 'max_queries' => $this->maxQueries, 'max_execution_timeout_seconds' => $this->maxExecutionTimeoutSeconds, 'max_context_tokens' => $this->maxContextTokens, 'max_download_mb' => $this->maxDownloadMb, 'requires_tradeoff_matrix' => $this->requiresTradeoffMatrix, 'requires_conflict_audit' => $this->requiresConflictAudit, 'rationale' => $this->rationale];
    }

    /** @param array<string, mixed> $data */
    public static function fromArray(array $data): self
    {
        if (!isset($data['level']) || !is_string($data['level'])) { throw new InvalidArgumentException("Missing or invalid 'level'."); }
        return new self($data['level'], (int)($data['min_sources'] ?? 0), (int)($data['max_queries'] ?? 0), (int)($data['max_execution_timeout_seconds'] ?? 0), (int)($data['max_context_tokens'] ?? 0), (float)($data['max_download_mb'] ?? 0.0), (bool)($data['requires_tradeoff_matrix'] ?? false), (bool)($data['requires_conflict_audit'] ?? false), (string)($data['rationale'] ?? ''));
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array { return $this->toArray(); }
}
