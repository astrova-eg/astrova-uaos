<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Engine;

use UniversalAgentOS\Research\Models\DepthProfile;

/**
 * Evaluates keywords, lifecycle stages, taxonomy domains, and dependency blast radius for ResearchDepthSelector.
 */
final class DepthKeywordClassifier
{
    private const LEVEL_RANK = [
        DepthProfile::LEVEL_L0 => 0,
        DepthProfile::LEVEL_L1 => 1,
        DepthProfile::LEVEL_L2 => 2,
        DepthProfile::LEVEL_L3 => 3,
        DepthProfile::LEVEL_L4 => 4,
    ];

    /**
     * @param array<int, string> $reasons
     */
    public function evaluateStageDepth(int $stage, array &$reasons): string
    {
        if ($stage >= 1 && $stage <= 3) {
            $reasons[] = "Lifecycle Stage {$stage} (Architecture/Specification) mandates >= L3";
            return DepthProfile::LEVEL_L3;
        }
        if ($stage === 7 || $stage === 8) {
            $reasons[] = "Lifecycle Stage {$stage} (Implementation Planning) mandates >= L2";
            return DepthProfile::LEVEL_L2;
        }
        return DepthProfile::LEVEL_L1;
    }

    /**
     * @param array<int, string> $targetDomains
     * @param array<int, string> $reasons
     */
    public function evaluateDomainDepth(array $targetDomains, array &$reasons): string
    {
        $highest = DepthProfile::LEVEL_L0;
        foreach ($targetDomains as $domain) {
            $upper = strtoupper(trim($domain));
            if ($upper === 'C' || $upper === 'D') {
                $reasons[] = "Domain {$upper} (Cryptography / Isolation) mandates L4 depth";
                $highest = $this->highestLevel([$highest, DepthProfile::LEVEL_L4]);
            } elseif ($upper === 'B') {
                $reasons[] = 'Domain B (Cybersecurity) mandates >= L3 depth';
                $highest = $this->highestLevel([$highest, DepthProfile::LEVEL_L3]);
            } elseif ($upper === 'A' || $upper === 'E' || $upper === 'H' || $upper === 'I') {
                $reasons[] = "Domain {$upper} mandates >= L2 depth";
                $highest = $this->highestLevel([$highest, DepthProfile::LEVEL_L2]);
            }
        }
        return $highest;
    }

    /**
     * @param array<string, mixed> $reasons
     */
    public function evaluateKeywordDepth(string $lowerPrompt, array &$reasons): string
    {
        if ($this->matchesAny($lowerPrompt, ResearchDepthSelector::CRITICAL_KEYWORDS)) {
            $reasons[] = 'Critical risk keywords detected in task prompt';
            return DepthProfile::LEVEL_L4;
        }
        if ($this->matchesAny($lowerPrompt, ResearchDepthSelector::HIGH_RISK_KEYWORDS)) {
            $reasons[] = 'High risk keywords detected in task prompt';
            return DepthProfile::LEVEL_L3;
        }
        if ($this->matchesAny($lowerPrompt, ResearchDepthSelector::MEDIUM_RISK_KEYWORDS)) {
            $reasons[] = 'Medium risk keywords detected in task prompt';
            return DepthProfile::LEVEL_L2;
        }
        return DepthProfile::LEVEL_L0;
    }

    /**
     * @param array<string, mixed> $metadata
     */
    public function hasDependencyBlastRadius(string $prompt, array $metadata): bool
    {
        if (str_contains($prompt, 'composer.json') || str_contains($prompt, 'composer require')
            || str_contains($prompt, 'composer update') || str_contains($prompt, 'package.json')) {
            return true;
        }
        return !empty($metadata['modifies_dependencies']) || !empty($metadata['modifies_framework_config']);
    }

    /**
     * @param array<int, string> $keywords
     */
    public function matchesAny(string $haystack, array $keywords): bool
    {
        foreach ($keywords as $keyword) {
            if (str_contains($haystack, $keyword)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array<int, string> $levels
     */
    public function highestLevel(array $levels): string
    {
        $maxRank = 0;
        $maxLevel = DepthProfile::LEVEL_L0;
        foreach ($levels as $lvl) {
            $r = self::LEVEL_RANK[$lvl] ?? 0;
            if ($r > $maxRank) {
                $maxRank = $r;
                $maxLevel = $lvl;
            }
        }
        return $maxLevel;
    }
}
