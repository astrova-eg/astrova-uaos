<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Repository;

use RuntimeException;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Security\Win32\Win32FsGuard;

/**
 * Atomic file swap, snapshot revisioning, and identifier containment for SourceRepository.
 */
final class SourceFileStorage
{
    public function __construct(
        private readonly ?Win32FsGuardInterface $fsGuard = null
    ) {
    }

    public function atomicSaveJson(string $targetPath, string $json, string $lockPath, string $historyDir, string $sourceId): void
    {
        $guard = $this->fsGuard ?? new Win32FsGuard();
        $lockFp = @fopen($lockPath, 'cb');
        if ($lockFp === false || !flock($lockFp, LOCK_EX)) {
            if ($lockFp !== false) { fclose($lockFp); }
            throw new RuntimeException("Lock failure persisting source '{$sourceId}'.");
        }
        try {
            if (file_exists($targetPath)) {
                $this->snapshotRevision($sourceId, $targetPath, $historyDir);
            }
            $tmp = dirname($targetPath) . DIRECTORY_SEPARATOR . '.' . $sourceId . '.' . bin2hex(random_bytes(8)) . '.tmp';
            if (file_put_contents($tmp, $json) === false) {
                throw new RuntimeException("Disk write failure persisting source '{$sourceId}'.");
            }
            @chmod($tmp, 0644);
            try {
                if (PHP_OS_FAMILY === 'Windows') {
                    file_exists($targetPath)
                        ? $guard->replaceExistingAtomic($targetPath, $tmp)
                        : $guard->createNewAtomic(dirname($targetPath), $targetPath, $json);
                    if (is_file($tmp)) { @unlink($tmp); }
                    return;
                }
                if (!@rename($tmp, $targetPath)) {
                    throw new RuntimeException("Atomic rename failed persisting source '{$sourceId}'.");
                }
            } catch (\Throwable $e) {
                if (is_file($tmp)) { @unlink($tmp); }
                throw new RuntimeException("Atomic persistence failed for source '{$sourceId}': " . $e->getMessage(), 0, $e);
            }
        } finally {
            flock($lockFp, LOCK_UN);
            fclose($lockFp);
        }
    }

    private function snapshotRevision(string $sourceId, string $currentFile, string $historyDir): void
    {
        $dir = $historyDir . DIRECTORY_SEPARATOR . $sourceId;
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        @copy($currentFile, $dir . DIRECTORY_SEPARATOR . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(4)) . '.json');
    }
}
