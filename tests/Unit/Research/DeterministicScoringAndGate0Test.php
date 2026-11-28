<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Research;

use UniversalAgentOS\Research\Engine\Gate0ClearanceVerifier;
use UniversalAgentOS\Research\Engine\ResearchOrchestrator;
use UniversalAgentOS\Research\Intelligence\FreshnessIntelligenceEngine;
use UniversalAgentOS\Research\Intelligence\TechnologyComparisonEngine;
use UniversalAgentOS\Research\Intelligence\TrustIntelligenceEngine;
use UniversalAgentOS\Research\Intelligence\VersionIntelligenceEngine;
use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\ExtractedClaim;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Research\Models\ResearchDossier;
use UniversalAgentOS\Research\Models\ResearchRequest;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Models\TrustPolicyConfiguration;
use UniversalAgentOS\Research\Repository\ResearchDossierRepository;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\EvidenceCollector;
use UniversalAgentOS\Tests\Assert;
use UniversalAgentOS\Validation\SpecificationChecker;

/**
 * REM-D-01 verification: deterministic scoring, PSL/IDNA corroboration dedup, boolean Gate 0 rules,
 * version/freshness fail-closed bounds, SpecificationChecker authenticity, and static audit guards.
 */
final class DeterministicScoringAndGate0Test
{
    public static function run(): void
    {
        self::assertPolicyAndDeterministicScoring();
        self::assertBooleanGate0BlocksHighScoreDossier();
        self::assertComparisonTieBreakAndReproducibilityManifest();
        self::assertSpecificationVerificationReal();
        self::assertNoFabricationOrOversizedFiles();
    }

    private static function assertPolicyAndDeterministicScoring(): void
    {
        Assert::assertEquals('PROVISIONAL_DEV_ONLY_V1_0_0', TrustPolicyConfiguration::POLICY_CALIBRATION_STATUS, 'HD-07 provisional policy status declared');

        $ts = gmdate('Y-m-d\TH:i:s\Z', 1700000000);
        $source = new SourceDefinition(
            sourceId: 'src-det-01',
            officialName: 'PHP Manual',
            description: 'Official PHP docs',
            owner: ['institution_name' => 'PHP Group', 'entity_type' => 'standards_organization'],
            canonicalUrl: 'https://www.php.net/manual/en/',
            domains: ['A'],
            subdomains: ['A.01'],
            authorityTier: 1,
            accessMechanisms: [['mechanism_type' => 'http', 'endpoint_url' => 'https://www.php.net', 'is_active' => true, 'verification_status' => 'fully_tested', 'evidence_reference' => 'PHP Manual Docs', 'verified_at' => $ts]],
            lastVerifiedAt: $ts,
            classificationEvidence: 'Official upstream documentation',
            verificationProfile: ['endpoint_verified' => true, 'connectivity_tested' => true]
        );

        $engine = new TrustIntelligenceEngine();
        $claim = new ExtractedClaim('CLM-DET-1', 'PHP 8.3 typed class constants are supported.', ExtractedClaim::STATUS_CORROBORATED_PRACTICE, 0.0, ['^8.3'], [['source_id' => 'src-det-01', 'content_hash' => hash('sha256', 'c1'), 'quote_segment' => 'PHP 8.3 typed class constants']]);
        $score1 = $engine->evaluateClaimConfidence($claim, $source, ['reference_time' => 1700003600, 'corroborating_sources' => ['https://sub.php.net/a', 'https://mirror.php.net/b']]);
        $score2 = $engine->evaluateClaimConfidence($claim, $source, ['reference_time' => 1700003600, 'corroborating_sources' => ['https://php.net/manual']]);
        Assert::assertEquals($score1, $score2, 'PSL/IDNA same-registrable-domain mirrors deduplicate to identical score');

        $unspecified = (new VersionIntelligenceEngine())->scoreClaimVersionMatch([], ['target_version' => '8.3.0']);
        Assert::assertEquals(0.00, $unspecified['score'], 'Empty applicableVersions yields 0.00 (never 1.00)');
        Assert::assertEquals('VERSION_UNSPECIFIED', $unspecified['code'], 'Empty applicableVersions classified VERSION_UNSPECIFIED');

        $freshness = new FreshnessIntelligenceEngine();
        $fCtx = ['reference_time' => 1700003600, 'ttl_override' => 168];
        Assert::assertEquals(0.00, $freshness->evaluateFreshness('not-a-timestamp', $source, $fCtx)->freshnessScore, 'Malformed timestamp clamps to 0.00');
        Assert::assertEquals(0.00, $freshness->evaluateFreshness('', $source, $fCtx)->freshnessScore, 'Unverified empty timestamp returns 0.00');
        Assert::assertEquals(0.00, $freshness->evaluateFreshness(gmdate('Y-m-d\TH:i:s\Z', 1700050000), $source, $fCtx)->freshnessScore, 'Future timestamp clamps to 0.00');
        Assert::assertTrue($freshness->evaluateFreshness(gmdate('Y-m-d\TH:i:s\Z', 1699000000), $source, ['reference_time' => 1700003600, 'ttl_override' => 24])->freshnessScore >= 0.05, 'Expired valid historical timestamp stays >= 0.05 floor');
    }

    private static function assertBooleanGate0BlocksHighScoreDossier(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_gate0_det_' . bin2hex(random_bytes(4));
        @mkdir($tmpDir . DIRECTORY_SEPARATOR . 'research' . DIRECTORY_SEPARATOR . 'dossiers', 0755, true);
        try {
            $resolver = new PathResolver($tmpDir);
            $repo = new ResearchDossierRepository(storageDir: $tmpDir . DIRECTORY_SEPARATOR . 'research', enableKnowledgeStore: false);
            $verifier = new Gate0ClearanceVerifier($repo, $resolver, new EvidenceCollector($resolver, new \UniversalAgentOS\Audit\JsonlAuditLogWriter($resolver)));

            $highConfVersionMismatch = new ExtractedClaim('CLM-VM-1', 'Feature verified.', ExtractedClaim::STATUS_VERSION_MISMATCH, 1.00, ['7.4'], [['source_id' => 'src-1', 'content_hash' => hash('sha256', 'v1'), 'quote_segment' => 'Feature verified in 7.4']]);
            $dossier = (new ResearchDossier(
                dossierId: 'DOS-BOOL-BLOCK', taskId: 'TASK-BOOL-BLOCK', projectIdentity: 'App', researchDepth: DepthProfile::LEVEL_L2,
                researchedAt: gmdate('Y-m-d\TH:i:s\Z'), sourcesConsulted: [['source_id' => 'src-1', 'domains' => ['A'], 'is_eligible' => true, 'lifecycle_state' => 'ACTIVE']], claims: [$highConfVersionMismatch],
                securityFindings: [['cve_id' => 'CVE-2026-9999', 'cvss' => 8.2]], expiresAt: gmdate('Y-m-d\TH:i:s\Z', time() + 3600)
            ))->seal();
            $repo->save($dossier);

            $res = $verifier->verifyClearance('TASK-BOOL-BLOCK', 2, DepthProfile::l2(), null, ['A', 'C']);
            Assert::assertTrue($res->isBlocked(), 'Boolean Gate 0 blocks score-1.00 dossier with VERSION_MISMATCH, missing domain C, and CVSS 8.2');
            Assert::assertEquals(Gate0ClearanceResult::STATUS_BLOCKED, $res->status, 'Status is BLOCKED');
        } finally {
            self::removeDir($tmpDir);
        }
    }

    private static function assertComparisonTieBreakAndReproducibilityManifest(): void
    {
        $crit = [TechnologyComparisonEngine::CRITERIA_SECURITY_POSTURE => ['score' => 0.8, 'nature' => TechnologyComparisonEngine::NATURE_VERIFIED_FACT, 'evidence_ref' => 'ref']];
        $res = (new TechnologyComparisonEngine())->compare('CMP-TIE-1', 'A', ['b-option', 'a-option'], ['b-option' => $crit, 'a-option' => $crit]);
        Assert::assertEquals('a-option', $res->recommendation['selected'] ?? '', 'Lexicographic tie-breaker orders identical candidates deterministically');

        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_orch_det_' . bin2hex(random_bytes(4));
        @mkdir($tmpDir . DIRECTORY_SEPARATOR . 'research' . DIRECTORY_SEPARATOR . 'dossiers', 0755, true);
        try {
            $resolver = new PathResolver($tmpDir);
            $repo = new ResearchDossierRepository(storageDir: $tmpDir . DIRECTORY_SEPARATOR . 'research', enableKnowledgeStore: false);
            $orchestrator = new ResearchOrchestrator($resolver, $repo, new Gate0ClearanceVerifier($repo, $resolver));
            $dossier = $orchestrator->conductResearch(new ResearchRequest('TASK-EMPTY-L2', 'Verify auth flow', DepthProfile::l2(), 2, ['A']));
            Assert::assertEquals(ResearchDossier::GATE_STATUS_BLOCKED, $dossier->gate0Status, 'Orchestrator blocks L2 with zero verifiable sources');
            Assert::assertTrue(isset($dossier->reproducibilityManifest['policy_version']), 'Dossier seals reproducibility manifest');
            Assert::assertEquals(TrustPolicyConfiguration::POLICY_CALIBRATION_STATUS, $dossier->reproducibilityManifest['policy_calibration_status'] ?? '', 'Manifest records calibration status');
        } finally {
            self::removeDir($tmpDir);
        }
    }

    private static function assertSpecificationVerificationReal(): void
    {
        $checker = new SpecificationChecker(dirname(__DIR__, 3) . DIRECTORY_SEPARATOR . 'resources');
        $invalid = $checker->verifySpecification(['objective' => '', 'acceptance_criteria' => [], 'constraints' => [], 'agent_id' => 'A01']);
        Assert::assertFalse($invalid['passed'], 'verifySpecification rejects empty objective and legacy A01 agent');
        $valid = $checker->verifySpecification(['objective' => 'Implement bounded HTTP transport', 'acceptance_criteria' => ['Size limit enforced'], 'constraints' => ['<= 150 lines'], 'agent_id' => 'ORCH-001']);
        Assert::assertTrue($valid['passed'], 'verifySpecification passes valid objective, criteria, constraints, and governed ORCH-001 agent');
    }

    private static function assertNoFabricationOrOversizedFiles(): void
    {
        $root = dirname(__DIR__, 3);
        Assert::assertTrue(!str_contains((string)file_get_contents($root . '/src/Validation/SpecificationChecker.php'), "'passed' => true"), 'SpecificationChecker has zero hardcoded passed=>true stubs');
        Assert::assertTrue(!str_contains((string)file_get_contents($root . '/src/Research/Engine/ResearchOrchestrator.php'), 'skip_eligibility_check'), 'ResearchOrchestrator never uses skip_eligibility_check');
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root . '/src/Research'));
        $oversized = [];
        foreach ($it as $file) {
            if ($file->isFile() && $file->getExtension() === 'php' && ($lines = count(file($file->getPathname()) ?: [])) > 150) {
                $oversized[] = $file->getFilename() . " ({$lines})";
            }
        }
        Assert::assertCount(0, $oversized, 'Zero src/Research PHP files exceed 150 lines: ' . implode(', ', $oversized));
    }

    private static function removeDir(string $dir): void
    {
        if (!is_dir($dir)) { return; }
        foreach (scandir($dir) ?: [] as $item) {
            if ($item !== '.' && $item !== '..') {
                $p = $dir . DIRECTORY_SEPARATOR . $item;
                is_dir($p) ? self::removeDir($p) : @unlink($p);
            }
        }
        @rmdir($dir);
    }
}
