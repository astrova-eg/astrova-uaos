<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Intelligence;

use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\DomainStrategy;

/**
 * Authoritative 16-domain taxonomy catalog and prompt keyword classifier (Domains A-P).
 */
final class DomainTaxonomyCatalog
{
    private const PROMPT_KEYWORDS = [
        'A' => ['software', 'code', 'php', 'laravel', 'architecture', 'refactor', 'api', 'framework', 'database', 'git'],
        'B' => ['security', 'vulnerability', 'cve', 'exploit', 'threat', 'pentest', 'firewall', 'soc2', 'owasp', 'jwt'],
        'C' => ['crypto', 'encryption', 'cipher', 'hash', 'signature', 'tls', 'pki', 'argon2', 'aes', 'rsa', 'secret'],
        'D' => ['multi-tenant', 'tenant', 'isolation', 'sandbox', 'rls', 'namespace', 'container', 'jail', 'seccomp'],
        'E' => ['ai', 'machine learning', 'llm', 'rag', 'embedding', 'prompt injection', 'model card', 'neural'],
        'F' => ['math', 'mathematics', 'statistics', 'probability', 'linear algebra', 'numerical', 'optimization'],
        'G' => ['physics', 'chemistry', 'biology', 'materials', 'si units', 'experimental dataset', 'laboratory'],
        'H' => ['medicine', 'clinical', 'healthcare', 'fda', 'drug', 'patient', 'disease', 'trial', 'treatment'],
        'I' => ['law', 'legal', 'gdpr', 'compliance', 'statute', 'regulation', 'copyright', 'license', 'treaty'],
        'J' => ['economics', 'finance', 'accounting', 'tax', 'banking', 'inflation', 'gdp', 'ifrs', 'gaap', 'audit'],
        'K' => ['engineering', 'industrial', 'iec 61508', 'hazop', 'plc', 'scada', 'robotics', 'quality engineering'],
        'L' => ['energy', 'agriculture', 'climate', 'environment', 'ipcc', 'solar', 'carbon', 'haccp'],
        'M' => ['education', 'linguistics', 'pedagogy', 'curriculum', 'history', 'philosophy', 'lexicon'],
        'N' => ['government', 'census', 'public data', 'gazette', 'oecd', 'united nations', 'world bank'],
        'O' => ['management', 'project management', 'pmbok', 'prince2', 'agile', 'scrum', 'itil', 'operations'],
        'P' => ['quantum computing', 'synthetic biology', 'crispr', 'space tech', 'bci', 'fusion', 'emerging'],
    ];

    /**
     * @return array<string, DomainStrategy>
     */
    public function buildCatalog(): array
    {
        return [
            'A' => new DomainStrategy('A', 'Software Engineering & Computer Science', 'formal_and_empirical', ['official_documentation', 'official_release_notes', 'source_code_repository', 'package_repository'], DepthProfile::LEVEL_L2, 2, 168, ['semver_release_alignment', 'active_support_window_check', 'upstream_framework_override'], 'pol-overlay-software-arch'),
            'B' => new DomainStrategy('B', 'Cybersecurity & Information Security', 'adversarial_and_empirical', ['vulnerability_database', 'security_advisory', 'standards_organization'], DepthProfile::LEVEL_L3, 3, 6, ['four_tier_vulnerability_applicability', 'cisa_kev_epss_escalation', 'cvss_threshold_gate_blocking'], 'pol-overlay-cybersecurity'),
            'C' => new DomainStrategy('C', 'Cryptography & Data Protection', 'formal_mathematical_standards', ['standards_organization', 'official_documentation', 'scientific_publication'], DepthProfile::LEVEL_L4, 3, 720, ['standard_dominance_nist_rfc_iso', 'side_channel_constant_time_audit', 'strict_rejection_of_proprietary_ciphers'], 'pol-overlay-cryptography'),
            'D' => new DomainStrategy('D', 'Isolation, Multi-Tenancy & Access Boundaries', 'systems_architecture_and_security', ['official_documentation', 'standards_organization', 'source_code_repository'], DepthProfile::LEVEL_L4, 3, 168, ['tenant_leakage_boundary_proof', 'row_level_security_enforcement', 'zero_trust_least_privilege'], 'pol-overlay-isolation'),
            'E' => new DomainStrategy('E', 'Artificial Intelligence & Machine Learning', 'empirical_and_statistical', ['scientific_publication', 'official_documentation', 'source_code_repository'], DepthProfile::LEVEL_L2, 2, 168, ['academic_benchmark_reproducibility', 'prompt_injection_defense_in_depth', 'model_card_transparency'], 'pol-base-global'),
            'F' => new DomainStrategy('F', 'Mathematics & Statistics', 'pure_formal_mathematics', ['scientific_publication', 'professional_institution'], DepthProfile::LEVEL_L2, 2, 720, ['formal_mathematical_proof_rigor', 'numerical_precision_bounds', 'ams_classification_alignment'], 'pol-overlay-empirical-sciences'),
            'G' => new DomainStrategy('G', 'Physics, Chemistry & Natural Sciences', 'empirical_and_experimental', ['scientific_publication', 'standards_organization'], DepthProfile::LEVEL_L2, 2, 720, ['peer_reviewed_mandatory_gating', 'crossref_retraction_checking', 'si_metrology_standards'], 'pol-overlay-empirical-sciences'),
            'H' => new DomainStrategy('H', 'Medicine, Healthcare & Life Sciences', 'clinical_evidence_and_regulatory', ['scientific_publication', 'professional_institution', 'official_documentation'], DepthProfile::LEVEL_L3, 3, 168, ['methodological_evidence_hierarchy_grade', 'clinical_status_gating_no_preprints', 'strict_jurisdictional_bindingness_fda_ema'], 'pol-overlay-medicine-clinical'),
            'I' => new DomainStrategy('I', 'Law, Regulations & Compliance', 'normative_and_statutory', ['standards_organization', 'official_documentation', 'professional_institution'], DepthProfile::LEVEL_L3, 2, 720, ['normative_hierarchy_legislation_over_guidance', 'temporal_validity_in_force_sunset_check', 'strict_territorial_jurisdiction_boundary'], 'pol-overlay-statutory-law'),
            'J' => new DomainStrategy('J', 'Economics, Finance & Business', 'empirical_economic_statistics', ['official_documentation', 'standards_organization', 'professional_institution'], DepthProfile::LEVEL_L2, 2, 24, ['primary_statistical_hierarchy_nso_cb_override', 'preliminary_vs_revised_vintage_tracking', 'gaap_ifrs_standards_compliance'], 'pol-overlay-macroeconomics'),
            'K' => new DomainStrategy('K', 'Engineering & Industrial Fields', 'applied_physical_engineering', ['standards_organization', 'professional_institution', 'official_documentation'], DepthProfile::LEVEL_L3, 2, 720, ['functional_safety_iec_61508', 'hazard_analysis_hazop_verification', 'consensus_standards_iso_ieee_asme'], 'pol-overlay-enterprise-governance'),
            'L' => new DomainStrategy('L', 'Energy, Agriculture & Environment', 'applied_environmental_science', ['standards_organization', 'scientific_publication', 'official_documentation'], DepthProfile::LEVEL_L2, 2, 168, ['ipcc_climate_data_alignment', 'iso_14001_sustainability_standards', 'grid_safety_interconnection_rules'], 'pol-base-global'),
            'M' => new DomainStrategy('M', 'Education, Languages & Humanities', 'humanities_and_linguistics', ['scientific_publication', 'professional_institution'], DepthProfile::LEVEL_L1, 2, 720, ['peer_reviewed_pedagogical_rigor', 'standardized_lexicon_corpus_provenance', 'curriculum_framework_alignment'], 'pol-base-global'),
            'N' => new DomainStrategy('N', 'Government, Public Data & International Organizations', 'official_public_records', ['official_documentation', 'standards_organization'], DepthProfile::LEVEL_L2, 2, 168, ['official_gazette_registry_validation', 'multilateral_institution_provenance', 'demographic_census_currency'], 'pol-overlay-macroeconomics'),
            'O' => new DomainStrategy('O', 'Management & Professional Services', 'professional_body_of_knowledge', ['standards_organization', 'professional_institution', 'independent_research'], DepthProfile::LEVEL_L2, 2, 720, ['established_bok_pmbok_prince2_iso31000', 'consulting_papers_relegated_to_tier4', 'enterprise_risk_framework_conformance'], 'pol-overlay-enterprise-governance'),
            'P' => new DomainStrategy('P', 'Additional & Emerging Domains', 'frontier_science_and_technology', ['scientific_publication', 'standards_organization', 'source_code_repository'], DepthProfile::LEVEL_L3, 3, 168, ['peer_reviewed_preprints_scrutiny', 'hardware_specification_verification', 'high_uncertainty_rejection_of_unverified_claims'], 'pol-base-global'),
        ];
    }

    /**
     * @return array<int, string>
     */
    public function classifyDomainsFromPrompt(string $prompt): array
    {
        $lp = strtolower($prompt);
        $hits = [];
        foreach (self::PROMPT_KEYWORDS as $domain => $keywords) {
            foreach ($keywords as $kw) {
                if (str_contains($lp, $kw)) {
                    $hits[] = $domain;
                    break;
                }
            }
        }
        return empty($hits) ? ['A'] : array_values(array_unique($hits));
    }

    /**
     * @param array<int, string> $depths
     */
    public function highestDepth(array $depths): string
    {
        $rank = [DepthProfile::LEVEL_L0 => 0, DepthProfile::LEVEL_L1 => 1, DepthProfile::LEVEL_L2 => 2, DepthProfile::LEVEL_L3 => 3, DepthProfile::LEVEL_L4 => 4];
        $maxRank = 0;
        $maxLvl = DepthProfile::LEVEL_L1;
        foreach ($depths as $d) {
            $r = $rank[$d] ?? 1;
            if ($r > $maxRank) {
                $maxRank = $r;
                $maxLvl = $d;
            }
        }
        return $maxLvl;
    }
}
