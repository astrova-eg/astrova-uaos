<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Feature;

use UniversalAgentOS\Laravel\Commands\AgentOsRunCommand;
use UniversalAgentOS\Laravel\UniversalAgentOSServiceProvider;
use UniversalAgentOS\Research\Contracts\ResearchEngineInterface;
use UniversalAgentOS\Research\Contracts\RetrievalProviderInterface;
use UniversalAgentOS\Research\Engine\Gate0ClearanceVerifier;
use UniversalAgentOS\Research\Engine\ResearchOrchestrator;
use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\ExtractedClaim;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Research\Models\ResearchDossier;
use UniversalAgentOS\Research\Models\ResearchRequest;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Repository\ResearchDossierRepository;
use UniversalAgentOS\Research\Retrieval\RetrievalManager;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\TaskEnvelope;
use UniversalAgentOS\Security\EvidenceCollector;
use UniversalAgentOS\Tests\Assert;

/**
 * Phase 4.7 Final Runtime Verification & Closure Test Suite.
 *
 * Verifies end-to-end RDEI runtime integration, Gate 0 security boundaries,
 * research integrity/sealing, failure safety, CLI subprocess, and Artisan command wiring.
 */
class RdeiPhase47ClosureVerificationTest
{
    public static function run(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_p47_verify_' . bin2hex(random_bytes(4));
        @mkdir($tmpDir . DIRECTORY_SEPARATOR . 'reports', 0755, true);
        @mkdir($tmpDir . DIRECTORY_SEPARATOR . 'evidence', 0755, true);
        @mkdir($tmpDir . DIRECTORY_SEPARATOR . 'research' . DIRECTORY_SEPARATOR . 'dossiers', 0755, true);
        @mkdir($tmpDir . DIRECTORY_SEPARATOR . 'research' . DIRECTORY_SEPARATOR . 'index', 0755, true);

        try {
            $resolver = new PathResolver(projectRootDir: $tmpDir);
            $repo = new ResearchDossierRepository(storageDir: $tmpDir . DIRECTORY_SEPARATOR . 'research');
            $evidence = new EvidenceCollector($resolver, new \UniversalAgentOS\Audit\JsonlAuditLogWriter($resolver));
            $verifier = new Gate0ClearanceVerifier($repo, $resolver, $evidence);

            $retrievalProvider = new class implements RetrievalProviderInterface {
                public function getName(): string { return 'closure_retrieval_provider'; }
                public function supports(SourceDefinition $source): bool { return true; }
                public function retrieve(string $target, SourceDefinition $source, array $options = []): array {
                    $body = "# Enterprise Security Guidelines\n\n"
                        . "Zero trust architecture enforces continuous authorization.\n\n"
                        . "Cryptographic signatures guarantee immutable provenance.";
                    return [
                        'content' => $body,
                        'hash' => hash('sha256', $body),
                        'format' => 'markdown',
                        'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
                    ];
                }
            };

            $retrieval = new RetrievalManager([$retrievalProvider]);
            $researchOrchestrator = new ResearchOrchestrator(
                pathResolver: $resolver,
                dossierRepository: $repo,
                clearanceVerifier: $verifier,
                retrievalManager: $retrieval,
                evidenceCollector: $evidence
            );

            $orchestrator = new Orchestrator(
                pathResolver: $resolver,
                evidenceCollector: $evidence,
                researchEngine: $researchOrchestrator
            );

            self::verifyEndToEndLifecycle($orchestrator, $repo);
            self::verifyResearchExceptionFailsClosed($resolver, $evidence);
            self::verifyDossierTamperingRejected($verifier);
            self::verifyCallerSuppliedClearanceImmunity($verifier);
            self::verifyTaskIsolationBoundaries($verifier, $repo);
            self::verifyArtisanCommandIntegration($tmpDir);
            self::verifyCliSubprocessExecution();
            self::verifyServiceProviderBootRegistration();
        } finally {
            self::recursiveRemove($tmpDir);
        }
    }

    private static function verifyEndToEndLifecycle(Orchestrator $orchestrator, ResearchDossierRepository $repo): void
    {
        $verifiedAt = gmdate('Y-m-d\TH:i:s\Z', time() - 3600);
        $makeSource = static fn (string $id, string $org): SourceDefinition => new SourceDefinition(
            sourceId: $id,
            officialName: "Authoritative Security Manual ({$org})",
            description: 'Zero trust architecture guidance',
            owner: ['entity_name' => $org, 'institution_name' => $org, 'entity_type' => 'Standard Body'],
            canonicalUrl: "https://{$id}.example.org/spec",
            domains: ['F'],
            subdomains: ['F.01'],
            authorityTier: 1,
            accessMechanisms: [['mechanism_type' => 'http', 'endpoint_url' => "https://{$id}.example.org/spec", 'is_active' => true, 'verification_status' => 'fully_tested', 'evidence_reference' => "Manual {$org} v1", 'verified_at' => $verifiedAt]],
            lastVerifiedAt: $verifiedAt,
            classificationEvidence: "Official specification by {$org}",
            verificationProfile: ['endpoint_verified' => true, 'connectivity_tested' => true]
        );
        $sources = [
            $makeSource('src-p47-01', 'NIST Working Group'),
            $makeSource('src-p47-02', 'IETF Security Directorate'),
            $makeSource('src-p47-03', 'OWASP Foundation'),
            $makeSource('src-p47-04', 'PHP Cryptography Board'),
        ];

        $task = new TaskEnvelope(
            taskId: 'TASK-P47-LIFECYCLE-01',
            taskPrompt: 'Implement cryptographic signature validation pipeline',
            agentId: null,
            stage: 10,
            metadata: [
                'sources' => $sources,
                'comparison_evidence' => [
                    'solution_a' => ['security_posture' => ['score' => 0.94, 'nature' => 'VERIFIED_FACT', 'evidence_references' => ['src-p47-01', 'src-p47-02']]],
                    'solution_b' => ['security_posture' => ['score' => 0.84, 'nature' => 'SOURCED_CLAIM', 'evidence_references' => ['src-p47-03', 'src-p47-04']]],
                ],
            ]
        );

        $plan = $orchestrator->planTask($task);
        Assert::assertFalse($plan['gate_0_blocked'], 'P4.7: Gate 0 is cleared with valid evidence');
        Assert::assertTrue($plan['gate_0_clearance']->isPassed(), 'P4.7: Gate 0 clearance is PASSED');
        Assert::assertStringContains('SECTION 2.6: VERIFIED RESEARCH & TECHNICAL EVIDENCE', (string)$plan['compiled_prompt'], 'P4.7: Prompt contains Section 2.6');

        $result = $orchestrator->execute($task);
        Assert::assertEquals('AWAITING_GATE4', $result->status, 'P4.7: Stage 10 without Gate 4 token halts cleanly at AWAITING_GATE4');
        Assert::assertEquals(3, $result->exitCode, 'P4.7: Exit code 3 for AWAITING_GATE4');
        Assert::assertFalse(str_contains($result->output, 'successfully planned and dispatched'), 'P4.7: Legacy fake stub removed');

        $dossier = $plan['research_dossier'];
        Assert::assertTrue($dossier instanceof ResearchDossier, 'P4.7: Real ResearchDossier created');
        Assert::assertTrue($dossier->isSealed(), 'P4.7: Dossier cryptographically sealed');
        Assert::assertTrue($dossier->verifyIntegrity(), 'P4.7: Cryptographic integrity verified');
        Assert::assertTrue($repo->has($dossier->dossierId), 'P4.7: Dossier persisted in repository');
    }

    private static function verifyResearchExceptionFailsClosed(PathResolver $resolver, EvidenceCollector $evidence): void
    {
        $throwingEngine = new class implements ResearchEngineInterface {
            public function conductResearch(ResearchRequest $request): ResearchDossier {
                throw new \RuntimeException('Simulated catastrophic network failure during retrieval');
            }
            public function getValidDossier(string $researchId): ?ResearchDossier { return null; }
            public function verifyClearance(string $taskId): Gate0ClearanceResult {
                return Gate0ClearanceResult::blocked($taskId, 'Failsafe blocked');
            }
        };

        $orch = new Orchestrator(pathResolver: $resolver, evidenceCollector: $evidence, researchEngine: $throwingEngine);
        $task = new TaskEnvelope('TASK-P47-EXCEPTION', 'Architect secure authentication cluster', null, 2);

        $plan = $orch->planTask($task);
        Assert::assertTrue($plan['gate_0_blocked'], 'P4.7: Research exception triggers gate_0_blocked');
        Assert::assertTrue($plan['compiled_prompt'] === null, 'P4.7: Prompt is suppressed on research exception');
        Assert::assertEquals(Gate0ClearanceResult::CONDITION_UNAVAILABLE_DEPENDENCY, $plan['gate_0_clearance']->operationalCondition, 'P4.7: Operational condition is UNAVAILABLE_DEPENDENCY');

        $result = $orch->execute($task);
        Assert::assertEquals('BLOCKED', $result->status, 'P4.7: Execution blocked on research exception');
        Assert::assertEquals(2, $result->exitCode, 'P4.7: Exit code 2');
        Assert::assertFalse(str_contains($result->output, 'successfully planned and dispatched'), 'P4.7: Dispatch NOT reached on exception');
    }

    private static function verifyDossierTamperingRejected(Gate0ClearanceVerifier $verifier): void
    {
        $claim = new ExtractedClaim('CLM-TAMPER', 'Zero trust statement', ExtractedClaim::STATUS_VERIFIED_AUTHORITATIVE, 0.95, ['8.2'], [
            ['source_id' => 'SRC-1', 'content_hash' => hash('sha256', 'x'), 'quote_segment' => 'quote']
        ]);

        $dossier = (new ResearchDossier(
            dossierId: 'DOS-P47-TAMPER',
            taskId: 'TASK-P47-TAMPER',
            projectIdentity: 'UAOS Core',
            researchDepth: DepthProfile::LEVEL_L1,
            researchedAt: gmdate('Y-m-d\TH:i:s\Z'),
            expiresAt: gmdate('Y-m-d\TH:i:s\Z', time() + 86400),
            sourcesConsulted: [['source_id' => 'SRC-1', 'is_eligible' => true, 'lifecycle_state' => 'ACTIVE']],
            claims: [$claim],
            gate0Status: ResearchDossier::GATE_STATUS_PASSED
        ))->seal();

        // Tamper with serialized claim statement while preserving citation structure
        $tamperedClaim = new ExtractedClaim(
            claimId: 'CLM-TAMPER',
            statement: 'TAMPERED STATEMENT',
            status: ExtractedClaim::STATUS_VERIFIED_AUTHORITATIVE,
            confidenceScore: 0.95,
            applicableVersions: ['8.2'],
            citations: [['source_id' => 'SRC-1', 'content_hash' => hash('sha256', 'x'), 'quote_segment' => 'quote']]
        );

        $tampered = new ResearchDossier(
            dossierId: $dossier->dossierId,
            taskId: $dossier->taskId,
            projectIdentity: $dossier->projectIdentity,
            researchDepth: $dossier->researchDepth,
            researchedAt: $dossier->researchedAt,
            expiresAt: $dossier->expiresAt,
            sourcesConsulted: $dossier->sourcesConsulted,
            claims: [$tamperedClaim],
            gate0Status: $dossier->gate0Status,
            dossierHash: $dossier->dossierHash // Original seal hash no longer matches modified claim
        );

        $res = $verifier->evaluateDossier($tampered, DepthProfile::l1());
        Assert::assertTrue($res->isBlocked(), 'P4.7: Tampered dossier hash is blocked by Gate 0');
        Assert::assertEquals(Gate0ClearanceResult::CONDITION_SECURITY_HOLD, $res->operationalCondition, 'P4.7: Tampering produces SECURITY_HOLD');
    }

    private static function verifyCallerSuppliedClearanceImmunity(Gate0ClearanceVerifier $verifier): void
    {
        // Dossier claims PASSED but has zero evidence
        $forged = (new ResearchDossier(
            dossierId: 'DOS-P47-FORGED',
            taskId: 'TASK-P47-FORGED',
            projectIdentity: 'UAOS Core',
            researchDepth: DepthProfile::LEVEL_L1,
            researchedAt: gmdate('Y-m-d\TH:i:s\Z'),
            expiresAt: gmdate('Y-m-d\TH:i:s\Z', time() + 86400),
            sourcesConsulted: [],
            claims: [],
            gate0Status: ResearchDossier::GATE_STATUS_PASSED
        ))->seal();

        $res = $verifier->evaluateDossier($forged, DepthProfile::l1());
        Assert::assertTrue($res->isBlocked(), 'P4.7: Verifier strictly ignores caller-supplied PASSED status');
    }

    private static function verifyTaskIsolationBoundaries(Gate0ClearanceVerifier $verifier, ResearchDossierRepository $repo): void
    {
        // Dossier belongs to TASK-ALPHA
        $claim = new ExtractedClaim('CLM-ISO', 'Statement', ExtractedClaim::STATUS_VERIFIED_AUTHORITATIVE, 0.9, ['8.2'], [
            ['source_id' => 'SRC-1', 'content_hash' => hash('sha256', 'a'), 'quote_segment' => 'quote']
        ]);
        $dossierAlpha = (new ResearchDossier(
            dossierId: 'DOS-ALPHA',
            taskId: 'TASK-ALPHA',
            projectIdentity: 'UAOS Core',
            researchDepth: DepthProfile::LEVEL_L1,
            researchedAt: gmdate('Y-m-d\TH:i:s\Z'),
            expiresAt: gmdate('Y-m-d\TH:i:s\Z', time() + 86400),
            sourcesConsulted: [['source_id' => 'SRC-1', 'is_eligible' => true, 'lifecycle_state' => 'ACTIVE']],
            claims: [$claim],
            gate0Status: ResearchDossier::GATE_STATUS_PASSED
        ))->seal();
        $repo->save($dossierAlpha);

        // Verifying TASK-BETA cannot claim clearance using TASK-ALPHA's dossier
        $resBeta = $verifier->verifyClearance('TASK-BETA', 1, DepthProfile::l1());
        Assert::assertTrue($resBeta->isBlocked(), 'P4.7: Task cannot reuse or leak dossier from another task');
        Assert::assertStringContains('No research dossier found for task', $resBeta->reason, 'P4.7: Verifier isolates dossiers strictly by task ID');

        // Evaluating DOS-ALPHA directly binds result exclusively to TASK-ALPHA
        $resEval = $verifier->evaluateDossier($dossierAlpha, DepthProfile::l1());
        Assert::assertEquals('TASK-ALPHA', $resEval->taskId, 'P4.7: Clearance result is cryptographically bound to TASK-ALPHA');
        Assert::assertFalse($resEval->taskId === 'TASK-BETA', 'P4.7: Dossier from TASK-ALPHA cannot be attributed to TASK-BETA');
    }

    private static function verifyArtisanCommandIntegration(string $tmpDir): void
    {
        $uaosRoot = str_replace('\\', '/', dirname(__DIR__, 2));
        $laravelAutoload = getenv('UAOS_LARAVEL_VENDOR_AUTOLOAD') ?: 'C:/laragon/www/project/vendor/autoload.php';
        Assert::assertTrue(file_exists($laravelAutoload), 'Real Laravel autoload available for RDEI Artisan command check');
        if (!is_file($tmpDir . DIRECTORY_SEPARATOR . 'index.php')) {
            file_put_contents($tmpDir . DIRECTORY_SEPARATOR . 'index.php', "<?php\ndeclare(strict_types=1);\n");
        }
        $script = <<<'PHP'
require '__LARAVEL_AUTOLOAD__';
require '__UAOS_ROOT__/vendor/autoload.php';
putenv('AGENT_OS_PROJECT_ROOT=' . '__TMP__');
$buf = new \Symfony\Component\Console\Output\BufferedOutput();
$in = new \Symfony\Component\Console\Input\ArrayInput([]);
$out = new \Illuminate\Console\OutputStyle($in, $buf);

$cmdL0 = new class(['prompt' => 'Fix typo in docblock comment', 'stage' => 1], $out) extends \UniversalAgentOS\Laravel\Commands\AgentOsRunCommand {
    public function __construct(private array $optionsMap, $out) { $this->output = $out; }
    public function option($key = null) { return $this->optionsMap[$key] ?? null; }
};
$codeL0 = $cmdL0->handle();

$cmdS10 = new class(['prompt' => 'Fix typo in docblock comment', 'stage' => 10], $out) extends \UniversalAgentOS\Laravel\Commands\AgentOsRunCommand {
    public function __construct(private array $optionsMap, $out) { $this->output = $out; }
    public function option($key = null) { return $this->optionsMap[$key] ?? null; }
};
$codeS10 = $cmdS10->handle();

$cmdL2 = new class(['prompt' => 'Architect microservices distributed queue', 'stage' => 2], $out) extends \UniversalAgentOS\Laravel\Commands\AgentOsRunCommand {
    public function __construct(private array $optionsMap, $out) { $this->output = $out; }
    public function option($key = null) { return $this->optionsMap[$key] ?? null; }
};
$codeL2 = $cmdL2->handle();
echo "L0={$codeL0};S10={$codeS10};L2={$codeL2}|" . $buf->fetch();
PHP;
        $code = str_replace(['__LARAVEL_AUTOLOAD__', '__UAOS_ROOT__', '__TMP__'], [str_replace('\\', '/', $laravelAutoload), $uaosRoot, str_replace('\\', '/', $tmpDir)], $script);
        $proc = proc_open([PHP_BINARY, '-r', $code], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $uaosRoot, null, ['bypass_shell' => true]);
        $out = is_resource($proc) ? trim((string)stream_get_contents($pipes[1])) : '';
        $err = is_resource($proc) ? trim((string)stream_get_contents($pipes[2])) : '';
        if (is_resource($proc)) { fclose($pipes[0]); fclose($pipes[1]); fclose($pipes[2]); proc_close($proc); }
        Assert::assertStringContains('L0=0;S10=3;L2=2|', $out, "P4.7: Real Laravel Artisan command integration failed: {$out} {$err}");
        Assert::assertFalse(str_contains($out, 'successfully planned and dispatched'), 'P4.7: Artisan run never returns legacy stub string');
    }

    private static function verifyCliSubprocessExecution(): void
    {
        $php = PHP_BINARY;
        $bin = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'agent-os';
        $cliTmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_p47_cli_' . bin2hex(random_bytes(4));
        mkdir($cliTmp . '/.agent-os/state', 0755, true);
        file_put_contents($cliTmp . '/composer.json', '{}');
        $prevEnv = getenv('AGENT_OS_PROJECT_ROOT');
        putenv('AGENT_OS_PROJECT_ROOT=' . $cliTmp);
        try {
            // Stage 10 without Gate 4 signature halts cleanly at AWAITING_GATE4
            $outS10 = shell_exec("\"{$php}\" \"{$bin}\" run --task=CLI-S10 --prompt=\"Fix typo in docblock comment\" --stage=10 2>&1");
            Assert::assertStringContains('awaiting Gate 4', (string)$outS10, 'P4.7: CLI pauses Stage 10 cleanly at AWAITING_GATE4');
            Assert::assertFalse(str_contains((string)$outS10, 'successfully planned and dispatched'), 'P4.7: CLI never returns fake stub');

            // L2 task without research fails closed
            $outL2 = shell_exec("\"{$php}\" \"{$bin}\" run --task=CLI-L2 --prompt=\"Architect distributed gateway\" --stage=2 2>&1");
            Assert::assertStringContains('failed Gate 0 research clearance', (string)$outL2, 'P4.7: CLI blocks L2 task without research');
            Assert::assertFalse(str_contains((string)$outL2, 'successfully planned and dispatched'), 'P4.7: CLI dispatch suppressed');
        } finally {
            putenv($prevEnv === false ? 'AGENT_OS_PROJECT_ROOT' : 'AGENT_OS_PROJECT_ROOT=' . $prevEnv);
            self::recursiveRemove($cliTmp);
        }
    }

    private static function verifyServiceProviderBootRegistration(): void
    {
        $uaosRoot = str_replace('\\', '/', dirname(__DIR__, 2));
        $laravelAutoload = getenv('UAOS_LARAVEL_VENDOR_AUTOLOAD') ?: 'C:/laragon/www/project/vendor/autoload.php';
        $code = "require '" . str_replace('\\', '/', $laravelAutoload) . "'; require '{$uaosRoot}/vendor/autoload.php'; "
            . '$registeredCommands = []; '
            . '$app = new class { public function runningInConsole(): bool { return true; } }; '
            . '$provider = new class($app, $registeredCommands) extends \UniversalAgentOS\Laravel\UniversalAgentOSServiceProvider { '
            . 'public function __construct(mixed $app, private array &$ref) { parent::__construct($app); } '
            . 'public function commands($commands): void { $this->ref = is_array($commands) ? $commands : func_get_args(); } '
            . '}; $provider->boot(); '
            . 'echo count($registeredCommands) . "|" . (in_array(\UniversalAgentOS\Laravel\Commands\AgentOsRunCommand::class, $registeredCommands, true) ? "Y" : "N");';
        $proc = proc_open([PHP_BINARY, '-r', $code], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, $uaosRoot, null, ['bypass_shell' => true]);
        $out = is_resource($proc) ? trim((string)stream_get_contents($pipes[1])) : '';
        $err = is_resource($proc) ? trim((string)stream_get_contents($pipes[2])) : '';
        if (is_resource($proc)) { fclose($pipes[0]); fclose($pipes[1]); fclose($pipes[2]); proc_close($proc); }
        Assert::assertEquals('7|Y', $out, "P4.7: Real Laravel ServiceProvider boot registration failed: {$out} {$err}");
    }

    private static function recursiveRemove(string $dir): void
    {
        if (!is_dir($dir)) return;
        $items = scandir($dir) ?: [];
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') continue;
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            is_dir($path) ? self::recursiveRemove($path) : @unlink($path);
        }
        @rmdir($dir);
    }
}
