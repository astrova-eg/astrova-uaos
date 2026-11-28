<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Integration\Runtime\Handoff;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\DTO\CapabilitySet;
use UniversalAgentOS\DTO\HandoffRequest;
use UniversalAgentOS\DTO\TaskRunRecord;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\SodViolationException;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Governance\SoD\SodPolicyValidator;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Runtime\Handoff\HandoffCoordinator;
use UniversalAgentOS\Runtime\Handoff\HandoffRepository;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\ReviewRouter;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies SQLite uaos_handoffs persistence, hop bounds, SoD, and ReviewRouter integration (REM-B-04).
 */
final class HandoffCoordinatorTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_b04_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        $pdo = null;
        try {
            $resolver = new PathResolver(projectRootDir: $tmp);
            $pdo = (new SqliteSchemaManager($resolver))->upgradeToV2();
            $taskRuns = new SqliteTaskRunRepository($pdo);
            $audit = new JsonlAuditLogWriter($resolver);
            $sod = new SodPolicyValidator($resolver, $audit, null, new AgentRoleIndex($resolver, new AuthorityMatrixLoader($resolver)));

            $taskRuns->saveRun(new TaskRunRecord('RUN-ROOT-1', 'T-H1', 'ORCH-001', 'RUNNING', 5));
            $coord = new HandoffCoordinator(new HandoffRepository($taskRuns, $pdo), $sod, $audit, maxHopDepth: 2);
            $coord->registerTargetCeiling('LCOR-001', new CapabilitySet(3, ['read_artifact', 'write_code', 'review_artifact'], ['src/']));
            $coord->registerTargetCeiling('AUD-002', new CapabilitySet(4, ['read_artifact', 'audit_deliverables'], []));

            $rootCaps = new CapabilitySet(1, ['read_artifact', 'write_code', 'review_artifact', 'audit_deliverables'], ['src/']);
            $g1 = $coord->initiateHandoff(new HandoffRequest('RUN-ROOT-1', 'RUN-ROOT-1', 'T-H1', 'ORCH-001', 'LCOR-001', 'write_code', new CapabilitySet(3, ['read_artifact', 'write_code'], ['src/App']), 0, 'Implement module'), $rootCaps);
            Assert::assertEquals(1, $g1->hopDepth, 'Hop 1 persisted in uaos_handoffs');

            $router = new ReviewRouter($sod, $coord);
            Assert::assertTrue($router->violatesSeparationOfDuties('LCOR-001', 'LCOR-001'), 'Self-review rejected');
            Assert::assertTrue($router->violatesSeparationOfDuties('LCOR-001', 'BE-001'), 'Same-Dept-B SoD audit violation rejected via SodPolicyInterface');
            $g2 = $router->routeReviewWithHandoff('RUN-ROOT-1', $g1->childRunId, 'T-H1', 'LCOR-001', 10, $g1->effectiveCapabilities, $g1->hopDepth);
            Assert::assertEquals('AUD-008', $g2->targetAgentId, 'Stage 10 routed to Dept-M AUD-008');
            Assert::assertEquals(2, $g2->hopDepth, 'Hop 2 linked via g1 childRunId');

            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $coord->initiateHandoff(new HandoffRequest('RUN-ROOT-1', $g2->childRunId, 'T-H1', 'AUD-008', 'AUD-001', 'audit_deliverables', $g2->effectiveCapabilities, 2, 'Too deep'), $g2->effectiveCapabilities), 'Hop >= maxHopDepth rejected');
            Assert::assertThrows(SodViolationException::class, static fn () => $coord->initiateHandoff(new HandoffRequest('RUN-ROOT-1', 'RUN-ROOT-1', 'T-H1', 'LCOR-001', 'LCOR-001', 'write_code', $g1->effectiveCapabilities, 0, 'Self'), $rootCaps), 'Circular self-handoff rejected');

            $coord->completeHandoff($g1->handoffId, 'COMPLETED');
            Assert::assertCount(2, $coord->listLineage('RUN-ROOT-1'), '2 persisted handoffs retrieved from uaos_handoffs');
            Assert::assertTrue(is_file($tmp . '/.agent-os/audit/runs/' . $g1->childRunId . '.jsonl'), 'Child run audit chain written');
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
