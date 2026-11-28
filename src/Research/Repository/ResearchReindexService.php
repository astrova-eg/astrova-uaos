<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Repository;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Persistence\SqliteSchemaManager;

/**
 * Audited rebuilder for uaos.sqlite::uaos_research_index validating cryptographic dossier seals.
 */
final class ResearchReindexService
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly ?AuditLogWriterInterface $auditWriter = null
    ) {
    }

    /** @return array{indexed: int, schema_version: string} */
    public function reindexSealedDossiers(string $runId = 'RESEARCH-REINDEX'): array
    {
        $mgr = new SqliteSchemaManager($this->pathResolver);
        $pdo = $mgr->upgradeToV2();
        $mgr->retireLegacyResearchCache($pdo);
        $pdo = null;

        $store = new SQLiteKnowledgeStore('', $this->pathResolver);
        $dossiersDir = $this->pathResolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'research' . DIRECTORY_SEPARATOR . 'dossiers';
        $count = $store->rebuildFromDirectory($dossiersDir, true);
        $store->close();

        $audit = $this->auditWriter ?? new JsonlAuditLogWriter($this->pathResolver);
        $audit->appendEvent($runId, 'RESEARCH_REINDEX', [
            'indexed_count' => $count,
            'dossiers_dir' => $dossiersDir,
        ]);

        return ['indexed' => $count, 'schema_version' => '2'];
    }
}
