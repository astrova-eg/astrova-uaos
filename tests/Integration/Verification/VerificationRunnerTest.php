<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Verification;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\CommandPolicyInterface;
use UniversalAgentOS\Contracts\GateCoordinatorInterface;
use UniversalAgentOS\Contracts\GateEvaluatorInterface;
use UniversalAgentOS\Contracts\ProcessRunnerInterface;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\GateEvaluationContext;
use UniversalAgentOS\DTO\ProcessExecutionResult;
use UniversalAgentOS\DTO\ValidatedCommand;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\DTO\VerificationPlan;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Exceptions\VerificationException;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Command\CommandPolicyValidator;
use UniversalAgentOS\Security\Command\ProcessRunner;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Tests\Assert;
use UniversalAgentOS\Verification\CategoryCommandResolver;
use UniversalAgentOS\Verification\VerificationOutputParser;
use UniversalAgentOS\Verification\VerificationRunner;
use UniversalAgentOS\Verification\VerificationRunRepository;

/**
 * Verifies full 5-category execution, real CommandPolicy/ProcessRunner integration, Gate 3 precondition,
 * disallowed command denial, and zero-skip SQLite persistence (REM-D-04).
 */
final class VerificationRunnerTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_d04_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/index.php', "<?php\ndeclare(strict_types=1);\n");
        $pdo = null;
        try {
            $resolver = new PathResolver(projectRootDir: $tmp);
            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $taskRuns = new SqliteTaskRunRepository($pdo);
            $audit = new JsonlAuditLogWriter($resolver);

            // 1. Live CommandPolicyValidator + ProcessRunner executes real php -l syntax check & blocks cmd /c injection
            $loader = new AuthorityMatrixLoader($resolver);
            $auth = new AuthorityPolicyValidator($resolver, $audit, $loader, new AgentRoleIndex($resolver, $loader));
            $pv = new PathValidator($resolver);
            $realPolicy = new CommandPolicyValidator($resolver, $pv, $auth, new Gate4Verifier($resolver, new PersistentNonceStore($resolver), $pv, new PinnedEd25519KeyProvider($resolver), $audit), $audit);
            $realRunner = new ProcessRunner($audit);
            $vRepo = new VerificationRunRepository($taskRuns);
            $runner = new VerificationRunner(new CategoryCommandResolver($realPolicy, 'LCOR-001'), $realRunner, new VerificationOutputParser(), $vRepo, null, $audit);

            $sumSyntax = $runner->runSuite('RUN-D04-REAL', new VerificationPlan('RUN-D04-REAL', $tmp, [VerificationCategory::SYNTAX_CHECK]));
            Assert::assertTrue($sumSyntax->allPassed, 'Real CommandPolicy + ProcessRunner executes php -l cleanly');
            Assert::assertCount(1, $vRepo->findByRunId('RUN-D04-REAL'), 'Syntax check persisted to uaos_verification_runs');

            Assert::assertThrows(
                VerificationException::class,
                static fn () => $runner->runSuite('RUN-D04-INJECT', new VerificationPlan('RUN-D04-INJECT', $tmp, [VerificationCategory::SYNTAX_CHECK], ['category_commands' => ['SYNTAX_CHECK' => ['cmd', '/c', 'whoami']]])),
                'CommandPolicy blocks disallowed shell injection before spawn'
            );

            // 2. Full 5-category suite with Gate 3 clearance check + skipped-test persistence failure
            $gateStub = new class implements GateCoordinatorInterface {
                public bool $cleared = false;
                public function registerEvaluator(GateEvaluatorInterface $e): void {}
                public function evaluateGate(int $g, GateEvaluationContext $c): GateCertificate { throw new GovernanceViolationException('unused'); }
                public function requireClearedThrough(int $g, string $runId): void {
                    if (!$this->cleared) { throw new GovernanceViolationException('Gate 3 not cleared'); }
                }
                public function listCertificates(string $runId): array { return []; }
            };
            $mockPolicy = new class implements CommandPolicyInterface {
                public function evaluate(string|array $command, string $cwd, string $agentId, string $runId, ?string $gate4 = null): ValidatedCommand {
                    return new ValidatedCommand(PHP_BINARY, hash_file('sha256', PHP_BINARY) ?: '', (array)$command, $cwd, false, hash('sha256', json_encode($command) ?: ''), 'TEST_RULE');
                }
                public function isDangerous(string|array $command): bool { return false; }
                public function tokenize(string|array $command): array { return (array)$command; }
            };
            $mockProc = new class implements ProcessRunnerInterface {
                public bool $injectSkip = false;
                public function run(ValidatedCommand $command, int $timeoutMs = 30000, ?string $taskId = null): ProcessExecutionResult {
                    if ($this->injectSkip && in_array('sec', $command->argv, true)) {
                        return new ProcessExecutionResult(0, '{"passed": 9, "failed": 0, "skipped": 1}', '', 15);
                    }
                    return new ProcessExecutionResult(0, '{"passed": 5, "failed": 0, "skipped": 0}', '', 10);
                }
                public function terminateTaskProcesses(string $taskId): int { return 0; }
            };

            $suiteRunner = new VerificationRunner(new CategoryCommandResolver($mockPolicy), $mockProc, new VerificationOutputParser(), $vRepo, $gateStub, $audit);
            $planAll = new VerificationPlan('RUN-D04-5CAT', $tmp, VerificationCategory::cases(), ['category_commands' => [
                'SYNTAX_CHECK' => ['php', '-l', 'index.php'], 'GOVERNANCE_CHECK' => ['php', 'gov'], 'BUILD_CHECK' => ['php', 'bld'],
                'BEHAVIORAL_SUITE' => ['php', 'beh'], 'SECURITY_SUITE' => ['php', 'sec'],
            ]]);
            Assert::assertThrows(VerificationException::class, static fn () => $suiteRunner->runSuite('RUN-D04-5CAT', $planAll), 'Missing Gate 3 clearance blocks VerificationRunner');

            $gateStub->cleared = true;
            $full = $suiteRunner->runSuite('RUN-D04-5CAT', $planAll);
            Assert::assertTrue($full->allPassed, 'All 5 categories pass when Gate 3 cleared and 0 skips');
            Assert::assertCount(5, $vRepo->findByRunId('RUN-D04-5CAT'), 'All 5 verification categories persisted in SQLite');

            $mockProc->injectSkip = true;
            Assert::assertThrows(VerificationException::class, static fn () => $suiteRunner->runSuite('RUN-D04-SKIP', $planAll), 'Exit 0 with skipped=1 throws VERIFICATION_FAILED');
            $skipRows = $vRepo->findByRunId('RUN-D04-SKIP');
            Assert::assertEquals('SKIPPED_CHECKS_FORBIDDEN', end($skipRows)->reasonCode, 'Skipped failure persisted in uaos_verification_runs');
        } finally {
            $pdo = null;
            gc_collect_cycles();
            self::rmDir($tmp);
        }
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) { return; }
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
        @rmdir($dir);
    }
}
