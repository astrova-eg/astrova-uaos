<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use InvalidArgumentException;
use UniversalAgentOS\Research\Contracts\DomainIntelligenceInterface;
use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\DomainStrategy;

/**
 * Domain-aware research intelligence engine implementing the authoritative 16-domain taxonomy (A-P).
 */
class DomainIntelligenceEngine implements DomainIntelligenceInterface
{
    /** @var array<string, DomainStrategy> */
    private array $catalog;
    private DomainTaxonomyCatalog $taxonomy;

    public function __construct(?DomainTaxonomyCatalog $taxonomy = null)
    {
        $this->taxonomy = $taxonomy ?? new DomainTaxonomyCatalog();
        $this->catalog = $this->taxonomy->buildCatalog();
    }

    public function getDomainStrategy(string $domainCode): DomainStrategy
    {
        $code = strtoupper(trim($domainCode));
        if (!isset($this->catalog[$code])) {
            throw new InvalidArgumentException("Unknown or unsupported domain code '{$domainCode}'. Allowed: A through P.");
        }
        return $this->catalog[$code];
    }

    public function getAllDomains(): array
    {
        return $this->catalog;
    }

    public function resolveMultiDomainStrategy(array $domainCodes): array
    {
        if (empty($domainCodes)) {
            $base = $this->catalog['A'];
            return [
                'resolved_domains' => ['A'],
                'primary_source_categories' => $base->primarySourceCategories,
                'minimum_depth' => $base->minimumDepth,
                'minimum_quorum' => $base->minimumQuorum,
                'minimum_ttl_hours' => $base->defaultTtlHours,
                'combined_verification_rules' => $base->verificationRules,
                'applied_overlays' => [$base->overlayPolicy],
                'strictness_notes' => ['Defaulted to Domain A (base software engineering).'],
                'unknown_domains' => [],
            ];
        }

        $resolved = $unknown = $sources = $rules = $overlays = $depths = $quorums = $ttls = [];
        foreach ($domainCodes as $rawCode) {
            $code = strtoupper(trim($rawCode));
            if (!isset($this->catalog[$code])) {
                $unknown[] = $rawCode;
                continue;
            }
            $strategy = $this->catalog[$code];
            $resolved[$code] = $strategy;
            $sources = array_merge($sources, $strategy->primarySourceCategories);
            $rules = array_merge($rules, $strategy->verificationRules);
            $overlays[] = $strategy->overlayPolicy;
            $depths[] = $strategy->minimumDepth;
            $quorums[] = $strategy->minimumQuorum;
            $ttls[] = $strategy->defaultTtlHours;
        }

        if (empty($resolved)) {
            $base = $this->catalog['A'];
            return [
                'resolved_domains' => ['A'],
                'primary_source_categories' => $base->primarySourceCategories,
                'minimum_depth' => DepthProfile::LEVEL_L2,
                'minimum_quorum' => 2,
                'minimum_ttl_hours' => 168,
                'combined_verification_rules' => $base->verificationRules,
                'applied_overlays' => ['pol-base-global'],
                'strictness_notes' => ['All provided domains were unknown; safely fell back to pol-base-global.'],
                'unknown_domains' => $unknown,
            ];
        }

        $notes = [];
        if (isset($resolved['B'])) { $notes[] = 'Domain B active: strict 4-tier CVE applicability & CVSS blocking apply.'; }
        if (isset($resolved['C'])) { $notes[] = 'Domain C active: strict NIST/RFC standard dominance and constant-time audit apply.'; }
        if (isset($resolved['D'])) { $notes[] = 'Domain D active: zero-trust tenant isolation boundaries strictly enforced.'; }
        if (isset($resolved['H'])) { $notes[] = 'Domain H active: clinical preprints prohibited from guideline claims.'; }
        if (isset($resolved['I'])) { $notes[] = 'Domain I active: statutory in-force validity & territorial jurisdiction enforced.'; }

        return [
            'resolved_domains' => array_keys($resolved),
            'primary_source_categories' => array_values(array_unique($sources)),
            'minimum_depth' => $this->taxonomy->highestDepth($depths),
            'minimum_quorum' => !empty($quorums) ? max($quorums) : 2,
            'minimum_ttl_hours' => !empty($ttls) ? min($ttls) : 168,
            'combined_verification_rules' => array_values(array_unique($rules)),
            'applied_overlays' => array_values(array_unique($overlays)),
            'strictness_notes' => $notes,
            'unknown_domains' => $unknown,
        ];
    }

    public function classifyDomainsFromPrompt(string $prompt): array
    {
        return $this->taxonomy->classifyDomainsFromPrompt($prompt);
    }
}
