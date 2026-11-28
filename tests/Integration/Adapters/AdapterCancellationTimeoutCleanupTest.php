<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Adapters;

use UniversalAgentOS\Adapters\Lifecycle\AdapterLifecycleTerminator;
use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\DTO\TaskRunRecord;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Runtime\Execution\ExecutionSession;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Command\ProcessRunner;
use UniversalAgentOS\Tests\Assert;

/**
 * Integration verification of timeout termination, real ProcessRunner, staging cleanup, and unbroken audit chain (REM-H-03).
 */
final class AdapterCancellationTimeoutCleanupTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_h03_int_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        $pdo = null;
        try {
            $resolver = new PathResolver(projectRootDir: $tmp);
            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $taskRuns = new SqliteTaskRunRepository($pdo);
            $audit = new JsonlAuditLogWriter($resolver);
            $session = new ExecutionSession($taskRuns, $audit);
            $procRunner = new ProcessRunner($audit);
            $terminator = new AdapterLifecycleTerminator($taskRuns, $audit, $resolver, $session, $procRunner);

            $taskRuns->saveRun(new TaskRunRecord('RUN-INT-T1', 'T-INT-1', 'LCOR-001', 'RUNNING', 9));
            $session->beginSession('RUN-INT-T1', 'T-INT-1');
            $tmpStage = $resolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'T-INT-1.uaos_tmp_stage';
            file_put_contents($tmpStage, 'uncommitted bytes');

            $terminator->terminateByTimeout('T-INT-1', 45);
            Assert::assertFalse(file_exists($tmpStage), 'State dir temporary staging artifact removed on timeout');
            Assert::assertEquals('FAILED_TIMEOUT', $taskRuns->findRun('RUN-INT-T1')?->status, 'Task run marked FAILED_TIMEOUT');
            Assert::assertTrue($session->isCancellationRequested(), 'Session cancel flag active in SQLite uaos_system_flags');

            $chain = (new AuditChainVerifier($resolver))->verifyRunLog('RUN-INT-T1');
            Assert::assertTrue($chain->valid && $chain->highestLocalSeq >= 2, 'Run log chain intact across session + cancel + timeout');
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
