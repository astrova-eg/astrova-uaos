<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Engine;

use InvalidArgumentException;
use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\ResearchRequest;

/**
 * Deterministic, explainable research depth selector for RDEI (L0 to L4).
 */
class ResearchDepthSelector
{
    public const CRITICAL_KEYWORDS = [
        'auth', 'authentication', 'crypto', 'cryptography', 'encryption',
        'token', 'tenant_id', 'sandbox', 'gateway', 'cve', 'firewall',
        'zero-trust', 'secret', 'permission', 'vulnerability', 'rbac',
    ];

    public const HIGH_RISK_KEYWORDS = [
        'architecture', 'database schema', 'queue worker', 'dependency',
        'third-party', 'orm', 'redis', 'migration', 'cache', 'concurrency',
        'distributed', 'event-driven', 'microservice', 'transaction',
    ];

    public const MEDIUM_RISK_KEYWORDS = [
        'service', 'controller', 'livewire', 'component', 'validation rule',
        'repository', 'endpoint', 'api', 'handler', 'middleware', 'view',
    ];

    public const TRIVIAL_KEYWORDS = [
        'typo', 'formatting', 'whitespace', 'indentation', 'rename variable',
        'comment', 'readme', 'docblock', 'local docs', 'fix typo',
    ];

    public const ESCALATION_DEPRECATED_API = 'DEPRECATED_API';
    public const ESCALATION_ACTIVE_CVE = 'ACTIVE_CVE';
    public const ESCALATION_CONTRADICTION = 'CONTRADICTION_DETECTED';
    public const ESCALATION_UNVETTED_PACKAGE = 'UNVETTED_PACKAGE';

    private DepthKeywordClassifier $classifier;

    public function __construct(?DepthKeywordClassifier $classifier = null)
    {
        $this->classifier = $classifier ?? new DepthKeywordClassifier();
    }

    /**
     * @param array<int, string> $targetDomains
     * @param array<string, mixed> $activeProfile
     * @param array<string, mixed> $metadata
     */
    public function selectDepth(
        string $taskPrompt,
        int $stage = 1,
        array $targetDomains = [],
        array $activeProfile = [],
        array $metadata = []
    ): DepthProfile {
        $trimmedPrompt = trim($taskPrompt);
        if ($trimmedPrompt === '') {
            throw new InvalidArgumentException('taskPrompt cannot be empty for depth selection.');
        }
        if ($stage < 1 || $stage > 14) {
            throw new InvalidArgumentException("Workflow stage must be between 1 and 14, got: {$stage}");
        }

        $lowerPrompt = strtolower($trimmedPrompt);
        $reasons = [];
        $isTrivial = $this->classifier->matchesAny($lowerPrompt, self::TRIVIAL_KEYWORDS);
        $hasDependencyBlast = $this->classifier->hasDependencyBlastRadius($lowerPrompt, $metadata);
        $domainDepth = $this->classifier->evaluateDomainDepth($targetDomains, $reasons);
        $keywordDepth = $this->classifier->evaluateKeywordDepth($lowerPrompt, $reasons);
        $stageDepth = $this->classifier->evaluateStageDepth($stage, $reasons);

        if ($isTrivial && !$hasDependencyBlast && $keywordDepth === DepthProfile::LEVEL_L0 && $domainDepth === DepthProfile::LEVEL_L0) {
            $selectedLevel = DepthProfile::LEVEL_L0;
            $reasons[] = 'Trivial local modification with zero external dependencies';
        } else {
            $selectedLevel = $this->classifier->highestLevel([$stageDepth, $keywordDepth, $domainDepth]);
        }

        if ($hasDependencyBlast) {
            $blastFloor = ($selectedLevel === DepthProfile::LEVEL_L4) ? DepthProfile::LEVEL_L4 : DepthProfile::LEVEL_L3;
            $selectedLevel = $this->classifier->highestLevel([$selectedLevel, $blastFloor]);
            $reasons[] = 'Dependency blast radius detected (composer/core modification)';
        }

        $rationale = sprintf('Assigned %s. Factors: %s.', $selectedLevel, empty($reasons) ? 'Default baseline' : implode('; ', array_unique($reasons)));
        return DepthProfile::forLevel($selectedLevel, $rationale);
    }

    public function selectForRequest(ResearchRequest $request): DepthProfile
    {
        return $this->selectDepth($request->taskPrompt, $request->stage, $request->targetDomains, $request->activeProfile, $request->metadata);
    }

    public function escalate(DepthProfile $current, string $escalationReason, ?string $detail = null): DepthProfile
    {
        $detailStr = $detail !== null ? " ({$detail})" : '';
        return match ($escalationReason) {
            self::ESCALATION_ACTIVE_CVE => DepthProfile::l4("Escalated from {$current->level} to L4: Active CVE advisory detected{$detailStr}."),
            self::ESCALATION_DEPRECATED_API => DepthProfile::forLevel($this->classifier->highestLevel([$current->level, DepthProfile::LEVEL_L3]), "Escalated from {$current->level} to L3/L4: Target API deprecated or removed upstream{$detailStr}."),
            self::ESCALATION_CONTRADICTION => DepthProfile::forLevel($this->classifier->highestLevel([$current->level, DepthProfile::LEVEL_L3]), "Escalated from {$current->level} to L3/L4: Contradiction detected across sources{$detailStr}."),
            self::ESCALATION_UNVETTED_PACKAGE => DepthProfile::forLevel($this->classifier->highestLevel([$current->level, DepthProfile::LEVEL_L3]), "Escalated from {$current->level} to L3: Unvetted third-party package introduced{$detailStr}."),
            default => DepthProfile::forLevel($this->classifier->highestLevel([$current->level, DepthProfile::LEVEL_L2]), "Escalated from {$current->level}: {$escalationReason}{$detailStr}."),
        };
    }
}
