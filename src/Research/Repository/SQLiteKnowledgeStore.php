<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Repository;

use PDO;
use PDOException;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;
use UniversalAgentOS\Persistence\SqliteWalConnectionFactory;
use UniversalAgentOS\Research\Models\ResearchDossier;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Reconstructible derived research index backed by WAL uaos.sqlite (zero silent reset deletion).
 */
class SQLiteKnowledgeStore
{
    private const TABLE = 'uaos_research_index';
    private string $sqlitePath;
    private PathResolverInterface $pathResolver;
    private ?PDO $pdo = null;

    public function __construct(string $sqlitePath = '', ?PathResolverInterface $pathResolver = null)
    {
        $this->pathResolver = $pathResolver ?? new PathResolver();
        $this->sqlitePath = $sqlitePath !== '' ? $sqlitePath : ($this->pathResolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'uaos.sqlite');
        $this->initialize();
    }

    public function isAvailable(): bool { return $this->pdo !== null; }
    public function getSqlitePath(): string { return $this->sqlitePath; }
    public function close(): void { $this->pdo = null; }

    public function indexDossier(ResearchDossier $dossier, string $filePath): void
    {
        if ($this->pdo === null) { return; }
        try {
            $sql = 'INSERT OR REPLACE INTO ' . self::TABLE . ' (dossier_id,task_id,project_identity,research_depth,researched_at,expires_at,gate_0_status,dossier_hash,is_sealed,file_path,indexed_at) VALUES (:d,:t,:p,:rd,:ra,:ex,:g0,:dh,:is,:fp,:ia)';
            $this->pdo->prepare($sql)->execute([
                ':d' => $dossier->dossierId, ':t' => $dossier->taskId, ':p' => $dossier->projectIdentity,
                ':rd' => $dossier->researchDepth, ':ra' => $dossier->researchedAt, ':ex' => $dossier->expiresAt,
                ':g0' => $dossier->gate0Status, ':dh' => $dossier->dossierHash, ':is' => $dossier->isSealed() ? 1 : 0,
                ':fp' => $filePath, ':ia' => time(),
            ]);
        } catch (PDOException $e) {
            $this->handlePdoFailure($e);
        }
    }

    /** @return array<int, string> */
    public function findDossierIdsByTaskId(string $taskId): array
    {
        if ($this->pdo === null) { return []; }
        try {
            $st = $this->pdo->prepare('SELECT dossier_id FROM ' . self::TABLE . ' WHERE task_id = :t ORDER BY researched_at DESC');
            $st->execute([':t' => $taskId]);
            return $st->fetchAll(PDO::FETCH_COLUMN) ?: [];
        } catch (PDOException $e) {
            $this->handlePdoFailure($e);
            return [];
        }
    }

    public function hasDossier(string $dossierId): bool
    {
        if ($this->pdo === null) { return false; }
        try {
            $st = $this->pdo->prepare('SELECT 1 FROM ' . self::TABLE . ' WHERE dossier_id = :d LIMIT 1');
            $st->execute([':d' => $dossierId]);
            return $st->fetchColumn() !== false;
        } catch (PDOException $e) {
            $this->handlePdoFailure($e);
            return false;
        }
    }

    public function removeDossier(string $dossierId): void
    {
        if ($this->pdo === null) { return; }
        try {
            $this->pdo->prepare('DELETE FROM ' . self::TABLE . ' WHERE dossier_id = :d')->execute([':d' => $dossierId]);
        } catch (PDOException $e) {
            $this->handlePdoFailure($e);
        }
    }

    public function countDossiers(): int
    {
        if ($this->pdo === null) { return 0; }
        try {
            $st = $this->pdo->query('SELECT COUNT(*) FROM ' . self::TABLE);
            return $st !== false ? (int)$st->fetchColumn() : 0;
        } catch (PDOException $e) {
            $this->handlePdoFailure($e);
            return 0;
        }
    }

    public function rebuildFromDirectory(string $dossiersDir, bool $requireValidSeal = false): int
    {
        if (!is_dir($dossiersDir) || $this->pdo === null || ($files = scandir($dossiersDir)) === false) { return 0; }
        $count = 0;
        foreach ($files as $file) {
            if (!str_ends_with($file, '.json') || str_starts_with($file, '.')) { continue; }
            $data = is_string($raw = file_get_contents($dossiersDir . DIRECTORY_SEPARATOR . $file)) ? json_decode($raw, true) : null;
            if (!is_array($data)) {
                if ($requireValidSeal) { throw new PersistenceCorruptionException("Invalid dossier JSON '{$file}' during reindex."); }
                continue;
            }
            try {
                $dossier = ResearchDossier::fromArray($data);
                if ($requireValidSeal && (!$dossier->isSealed() || !$dossier->verifyIntegrity())) {
                    throw new PersistenceCorruptionException("Sealed cryptographic digest mismatch in dossier '{$file}'.");
                }
                $this->indexDossier($dossier, $file);
                $count++;
            } catch (PersistenceCorruptionException $e) {
                throw $e;
            } catch (\Throwable $e) {
                if ($requireValidSeal) { throw new PersistenceCorruptionException("Failed verifying dossier '{$file}': " . $e->getMessage(), 'HARD_LOCK', 0, $e); }
            }
        }
        return $count;
    }

    private function initialize(): void
    {
        try {
            $this->pdo = SqliteWalConnectionFactory::openRawWal($this->sqlitePath, $this->pathResolver);
            $this->pdo->exec('CREATE TABLE IF NOT EXISTS ' . self::TABLE . ' (dossier_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, project_identity TEXT NOT NULL, research_depth TEXT NOT NULL, researched_at TEXT NOT NULL, expires_at TEXT, gate_0_status TEXT NOT NULL, dossier_hash TEXT NOT NULL, is_sealed INTEGER NOT NULL, file_path TEXT NOT NULL, indexed_at INTEGER NOT NULL); CREATE INDEX IF NOT EXISTS idx_uaos_research_task_id ON ' . self::TABLE . '(task_id); CREATE INDEX IF NOT EXISTS idx_uaos_research_at ON ' . self::TABLE . '(researched_at); CREATE INDEX IF NOT EXISTS idx_uaos_research_exp ON ' . self::TABLE . '(expires_at);');
        } catch (PersistenceCorruptionException $e) { throw $e; }
        catch (\Throwable) { $this->pdo = null; }
    }

    private function handlePdoFailure(PDOException $e): void
    {
        $msg = strtolower($e->getMessage());
        if (str_contains($msg, 'corrupt') || str_contains($msg, 'malformed') || str_contains($msg, 'not a database') || str_contains($msg, 'disk i/o')) { KnowledgeStoreForensics::quarantineAndHalt($this->sqlitePath, $this->pathResolver->getProjectAuditRecoveryDir(), $e, $e->getMessage()); }
    }
}
