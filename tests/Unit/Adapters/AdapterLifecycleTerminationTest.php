<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Adapters;

use RuntimeException;
use UniversalAgentOS\Adapters\CliAdapter;
use UniversalAgentOS\Adapters\Context\AgentContextLoader;
use UniversalAgentOS\Adapters\Lifecycle\AdapterLifecycleTerminator;
use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\ProcessRunnerInterface;
use UniversalAgentOS\DTO\ProcessExecutionResult;
use UniversalAgentOS\DTO\TaskRunRecord;
use UniversalAgentOS\DTO\ValidatedCommand;
use UniversalAgentOS\Exceptions\AdapterLifecycleException;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Runtime\Execution\ExecutionSession;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\SkillEngine;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies cancellation/timeout pipeline, idempotency, and partial-cleanup error bubbling (REM-H-03).
 */
final class AdapterLifecycleTerminationTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_h03_unit_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');

        $pdo = null;
        try {
            $resolver = new PathResolver(projectRootDir: $tmp);
            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $taskRuns = new SqliteTaskRunRepository($pdo);
            $audit = new JsonlAuditLogWriter($resolver);
            $session = new ExecutionSession($taskRuns, $audit);

            $procStub = new class implements ProcessRunnerInterface {
                public int $killCalls = 0;
                public bool $failKill = false;
                public function run(ValidatedCommand $command, int $timeoutMs = 30000, ?string $taskId = null): ProcessExecutionResult {
                    return new ProcessExecutionResult(0, '', '', 1);
                }
                public function terminateTaskProcesses(string $taskId): int {
                    $this->killCalls++;
                    if ($this->failKill) { throw new RuntimeException('Simulated TerminateProcess error'); }
                    return 2;
                }
            };

            $pv = new PathValidator($resolver);
            $gw = ToolGatewayFactory::build($resolver, $pv, new Gate4Verifier($resolver, new PersistentNonceStore($resolver), $pv, new PinnedEd25519KeyProvider($resolver), $audit), $audit, new PersistentNonceStore($resolver), new Win32FsGuard());
            $auth = new AuthorityPolicyValidator($resolver, $audit);
            $loader = new AgentContextLoader($resolver, $auth, new SkillEngine($resolver, $auth), $audit);
            $term = new AdapterLifecycleTerminator($taskRuns, $audit, $resolver, $session, $procStub);
            $adapter = new CliAdapter($resolver, $gw, $loader, null, null, null, $term);

            // 1. Cancellation aborts session, kills process, cleans staging, updates DB to CANCELLED & duplicates are idempotent
            $taskRuns->saveRun(new TaskRunRecord('RUN-CAN-1', 'T-CAN-1', 'LCOR-001', 'RUNNING', 9));
            $session->beginSession('RUN-CAN-1', 'T-CAN-1');
            $staging = $tmp . '/T-CAN-1.uaos_tmp_abc';
            file_put_contents($staging, 'partial');
            $adapter->handleCancellation('T-CAN-1', 'User pressed Ctrl+C');
            Assert::assertTrue($session->isCancellationRequested(), 'Session flagged aborted by handleCancellation');
            Assert::assertFalse(file_exists($staging), 'Temporary staging file unlinked cleanly');
            Assert::assertEquals('CANCELLED', $taskRuns->findRun('RUN-CAN-1')?->status, 'SQLite status transitioned to CANCELLED');

            $killsBefore = $procStub->killCalls;
            $adapter->handleCancellation('T-CAN-1', 'Duplicate signal');
            Assert::assertEquals($killsBefore, $procStub->killCalls, 'Duplicate cancellation is strictly idempotent');

            // 2. Timeout uses same pipeline (FAILED_TIMEOUT) and partial error still persists terminal DB + audit before bubbling
            $taskRuns->saveRun(new TaskRunRecord('RUN-TMO-1', 'T-TMO-1', 'LCOR-001', 'RUNNING', 9));
            $procStub->failKill = true;
            Assert::assertThrows(AdapterLifecycleException::class, static fn () => $adapter->handleTimeout('T-TMO-1', 30), 'Process kill failure bubbles AdapterLifecycleException');
            Assert::assertEquals('FAILED_TIMEOUT', $taskRuns->findRun('RUN-TMO-1')?->status, 'Terminal FAILED_TIMEOUT persisted despite teardown error');
            Assert::assertTrue((new AuditChainVerifier($resolver))->verifyRunLog('RUN-TMO-1')->valid, 'Audit hash chain valid across timeout failure');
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
