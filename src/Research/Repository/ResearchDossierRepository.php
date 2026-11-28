<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Repository;

use InvalidArgumentException;
use JsonException;
use RuntimeException;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;
use UniversalAgentOS\Research\Contracts\DossierRepositoryInterface;
use UniversalAgentOS\Research\Models\ResearchDossier;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Persistent repository for sealed Research Dossiers backed by unified uaos.sqlite index (REM-F-03).
 */
class ResearchDossierRepository implements DossierRepositoryInterface
{
    private string $storageDir;
    private string $dossiersDir;
    private string $locksDir;
    private ?SQLiteKnowledgeStore $knowledgeStore = null;
    private DossierFileStorage $fileStorage;

    public function __construct(
        ?PathResolverInterface $pathResolver = null,
        ?string $storageDir = null,
        ?SQLiteKnowledgeStore $knowledgeStore = null,
        bool $enableKnowledgeStore = true,
        ?Win32FsGuardInterface $fsGuard = null
    ) {
        $resolver = $pathResolver ?? new PathResolver();
        $customDir = $storageDir !== null && trim($storageDir) !== '';
        $this->storageDir = $customDir
            ? rtrim(str_replace('/', DIRECTORY_SEPARATOR, (string)$storageDir), DIRECTORY_SEPARATOR)
            : $resolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'research';
        $this->dossiersDir = $this->storageDir . DIRECTORY_SEPARATOR . 'dossiers';
        $this->locksDir = $this->storageDir . DIRECTORY_SEPARATOR . 'locks';
        $this->fileStorage = new DossierFileStorage($fsGuard);
        foreach ([$this->dossiersDir, $this->locksDir] as $dir) {
            if (!is_dir($dir)) { @mkdir($dir, 0755, true); }
        }
        if ($enableKnowledgeStore) {
            $dbPath = $customDir
                ? ($this->storageDir . DIRECTORY_SEPARATOR . 'state' . DIRECTORY_SEPARATOR . 'uaos.sqlite')
                : ($resolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'uaos.sqlite');
            $this->knowledgeStore = $knowledgeStore ?? new SQLiteKnowledgeStore($dbPath, $resolver);
            if (!$this->knowledgeStore->isAvailable()) { $this->knowledgeStore = null; }
        }
    }

    public function save(ResearchDossier $dossier): string
    {
        $this->fileStorage->assertSafeIdentifier($dossier->dossierId, 'dossierId');
        $this->fileStorage->assertSafeIdentifier($dossier->taskId, 'taskId');
        $target = $this->fileStorage->resolvePath($this->dossiersDir, $dossier->dossierId, '.json', 'dossierId');
        $lock = $this->fileStorage->resolvePath($this->locksDir, $dossier->dossierId, '.lock', 'dossierId');
        try {
            $json = json_encode($dossier->toArray(), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new RuntimeException("Serialization failure for dossier '{$dossier->dossierId}'.", 0, $e);
        }
        $lockFp = @fopen($lock, 'cb');
        if ($lockFp === false || !flock($lockFp, LOCK_EX)) {
            if ($lockFp !== false) { fclose($lockFp); }
            throw new RuntimeException("Storage lock failure persisting dossier: '{$dossier->dossierId}'.");
        }
        $tmp = $this->dossiersDir . DIRECTORY_SEPARATOR . '.' . $dossier->dossierId . '.' . bin2hex(random_bytes(8)) . '.tmp';
        try {
            if (file_put_contents($tmp, $json) === false) {
                throw new RuntimeException("Storage I/O failure persisting dossier: '{$dossier->dossierId}'.");
            }
            @chmod($tmp, 0644);
            $this->fileStorage->publishFile($tmp, $target, $dossier->dossierId);
            if ($this->knowledgeStore !== null && $this->knowledgeStore->isAvailable()) {
                try {
                    $this->knowledgeStore->indexDossier($dossier, $dossier->dossierId . '.json');
                } catch (PersistenceCorruptionException $e) {
                    throw $e;
                }
            }
        } finally {
            if (is_file($tmp)) { @unlink($tmp); }
            flock($lockFp, LOCK_UN);
            fclose($lockFp);
        }
        return $dossier->dossierId;
    }

    public function get(string $dossierId): ?ResearchDossier
    {
        $target = $this->fileStorage->resolvePath($this->dossiersDir, $dossierId, '.json', 'dossierId');
        $lock = $this->fileStorage->resolvePath($this->locksDir, $dossierId, '.lock', 'dossierId');
        $lockFp = @fopen($lock, 'cb');
        if ($lockFp !== false) { @flock($lockFp, LOCK_SH); }
        try {
            if (!is_file($target)) { return null; }
            $raw = @file_get_contents($target);
            if ($raw === false) { throw new RuntimeException("Storage access error reading dossier: '{$dossierId}'."); }
        } finally {
            if ($lockFp !== false) { @flock($lockFp, LOCK_UN); @fclose($lockFp); }
        }
        $data = json_decode($raw, true);
        if (!is_array($data)) { throw new RuntimeException("Stored dossier '{$dossierId}' is malformed."); }
        $dossier = ResearchDossier::fromArray($data);
        if ($dossier->isSealed() && !$dossier->verifyIntegrity()) {
            throw new InvalidArgumentException("Stored dossier '{$dossierId}' failed cryptographic integrity verification.");
        }
        return $dossier;
    }

    public function findByTaskId(string $taskId): ?ResearchDossier
    {
        $this->fileStorage->assertSafeIdentifier($taskId, 'taskId');
        $ids = [];
        if ($this->knowledgeStore !== null && $this->knowledgeStore->isAvailable()) {
            $ids = $this->knowledgeStore->findDossierIdsByTaskId($taskId);
        }
        if ($ids === []) {
            $ids = $this->fileStorage->scanDossierIdsByTaskId($this->dossiersDir, $taskId);
        }
        foreach ($ids as $id) {
            try {
                $d = $this->get($id);
                if ($d !== null && !$d->isExpired()) { return $d; }
            } catch (\Throwable) {
                continue;
            }
        }
        return null;
    }

    public function has(string $dossierId): bool { return is_file($this->fileStorage->resolvePath($this->dossiersDir, $dossierId, '.json', 'dossierId')); }
    public function verifyIntegrity(ResearchDossier $dossier): bool { return $dossier->isSealed() && $dossier->verifyIntegrity(); }
    public function getStorageDir(): string { return $this->storageDir; }
    public function getDossiersDir(): string { return $this->dossiersDir; }
    public function getLocksDir(): string { return $this->locksDir; }
    public function getKnowledgeStore(): ?SQLiteKnowledgeStore { return $this->knowledgeStore; }
}
