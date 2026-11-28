<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Persistence;

use PDO;
use UniversalAgentOS\DTO\DepthProfile;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\LlmResponse;
use UniversalAgentOS\DTO\TaskRunRecord;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;
use UniversalAgentOS\Exceptions\PersistenceException;
use UniversalAgentOS\Persistence\SqliteBackupManager;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Persistence\SqliteWalConnectionFactory;
use UniversalAgentOS\Research\Models\DepthProfile as ResearchDepthProfile;
use UniversalAgentOS\Research\Models\ExtractedClaim;
use UniversalAgentOS\Research\Models\ResearchDossier;
use UniversalAgentOS\Research\Repository\ResearchReindexService;
use UniversalAgentOS\Research\Repository\SQLiteKnowledgeStore;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies unified uaos.sqlite schema v2, research_cache.sqlite retirement, fail-closed corruption,
 * Section 25.1 non-destructive rollback, audited reindex, and static legacy pattern absence (REM-F-03).
 */
final class UnifiedSqliteV2AndResearchTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_f03_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/research/index', 0755, true);
        mkdir($tmp . '/.agent-os/research/dossiers', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);

        try {
            $res = new PathResolver(projectRootDir: $tmp);
            (new PersistentNonceStore($res))->consumeNonce('n-f03-1', 'T-F03', time() + 600);

            // Synthetic legacy research_cache.sqlite + sealed dossier
            $legacyPath = $tmp . '/.agent-os/research/index/research_cache.sqlite';
            $legPdo = new PDO('sqlite:' . $legacyPath);
            $legPdo->exec('CREATE TABLE IF NOT EXISTS research_index (dossier_id TEXT PRIMARY KEY); INSERT INTO research_index VALUES ("OLD");');
            $legPdo = null;

            $dossier = (new ResearchDossier(
                'DOS-F03-1', 'T-F03', 'proj', ResearchDepthProfile::LEVEL_L1, '2026-11-27T00:00:00Z', null, [],
                [new ExtractedClaim('CLM-1', 'Sealed fact', ExtractedClaim::STATUS_VERIFIED_AUTHORITATIVE, 0.99)]
            ))->seal();
            file_put_contents($tmp . '/.agent-os/research/dossiers/DOS-F03-1.json', json_encode($dossier->toArray(), JSON_PRETTY_PRINT));

            $mgr = new SqliteSchemaManager($res);
            $pdo = $mgr->upgradeToV2();
            Assert::assertTrue(file_exists($tmp . '/.agent-os/state/uaos.sqlite.pre-v2.bak'), 'Online backup uaos.sqlite.pre-v2.bak created');
            Assert::assertTrue($mgr->retireLegacyResearchCache($pdo), 'Legacy research_cache.sqlite retired cleanly');
            Assert::assertFalse(file_exists($legacyPath), 'Active research_cache.sqlite removed after archive verification');
            Assert::assertTrue(file_exists($tmp . '/.agent-os/state/archive/research_cache.sqlite.retired.bak'), 'Retired backup archived');

            $repo = new SqliteTaskRunRepository($pdo);
            $repo->saveRun(new TaskRunRecord('RUN-F03', 'T-F03', 'LCOR-001', 'RUNNING', 5));
            $repo->transitionRunStatus('RUN-F03', 'RUNNING', 'COMPLETED', 10, 'done');
            Assert::assertEquals('COMPLETED', $repo->findRun('RUN-F03')?->status, 'Task run status transitioned');
            Assert::assertThrows(PersistenceException::class, static fn () => $repo->transitionRunStatus('RUN-F03', 'RUNNING', 'FAILED'), 'Stale CAS transition rejected');
            $repo->saveGateCertificate(new GateCertificate('CERT-1', 'RUN-F03', 0, 'PASS', hash('sha256', 'c'), '2026-11-27T00:00:00Z'));
            $repo->recordLlmUsage('RUN-F03', 'SESS-1', new LlmResponse('openai', 'gpt-4o', 'ok', [], 'stop', 10, 5, 125));
            Assert::assertEquals(125, $repo->getSessionLlmUsage('SESS-1')['cost_microusd'], 'LLM micro-USD recorded in uaos_llm_usage');

            // Section 25.1 non-destructive rollback check: newer consumed nonce blocks restoring pre-v2 snapshot
            $preBakPdo = SqliteWalConnectionFactory::openRawWal($tmp . '/.agent-os/state/uaos.sqlite.pre-v2.bak', $res);
            $pdo->exec("INSERT INTO consumed_nonces (nonce, task_id, consumed_at, expires_at) VALUES ('n-post', 'T-POST', 100, 9999999999)");
            $bakMgr = new SqliteBackupManager($res);
            Assert::assertThrows(PersistenceCorruptionException::class, static fn () => $bakMgr->assertSafeToRestore($pdo, $preBakPdo), 'Section 25.1 blocks restore over newer nonce');
            $preBakPdo = null;
            $pdo = null;

            // Audited reindex rejects tampered dossier and succeeds on clean dossier
            $reindex = new ResearchReindexService($res);
            $info = $reindex->reindexSealedDossiers('RUN-REINDEX');
            Assert::assertEquals(1, $info['indexed'], 'Sealed dossier reindexed cleanly into uaos_research_index');
            file_put_contents($tmp . '/.agent-os/research/dossiers/DOS-TAMPER.json', json_encode(array_merge($dossier->toArray(), ['dossier_id' => 'DOS-TAMPER'])));
            Assert::assertThrows(PersistenceCorruptionException::class, static fn () => $reindex->reindexSealedDossiers('RUN-REINDEX-FAIL'), 'Tampered dossier rejected by reindex');
            @unlink($tmp . '/.agent-os/research/dossiers/DOS-TAMPER.json');

            // Corrupt DB triggers HARD_LOCK preserving forensic snapshot and never unlinking
            $corruptDb = $tmp . '/corrupt_store.sqlite';
            file_put_contents($corruptDb, 'CORRUPTED_SQLITE_BYTES');
            Assert::assertThrows(PersistenceCorruptionException::class, static fn () => new SQLiteKnowledgeStore($corruptDb, $res), 'Corrupt DB triggers HARD_LOCK');
            Assert::assertTrue(file_exists($corruptDb), 'Corrupt DB never silently unlinked');
            Assert::assertTrue(count(glob($tmp . '/.agent-os/audit/recovery/corrupt_store.sqlite.corrupt.*.evid') ?: []) >= 1, 'Forensic evidence preserved');

            // Static legacy sweep across src/Research & src/Persistence
            $srcStore = (string)file_get_contents(dirname(__DIR__, 3) . '/src/Research/Repository/SQLiteKnowledgeStore.php');
            Assert::assertFalse(str_contains($srcStore, 'healCorruption') || str_contains($srcStore, '@unlink'), 'SQLiteKnowledgeStore has zero healCorruption or @unlink');
        } finally {
            gc_collect_cycles();
            self::rmDir($tmp);
        }
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) return;
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
        @rmdir($dir);
    }
}
