<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use PDO;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Exceptions\NonceMigrationConflictException;

/**
 * Phase B of B-01: crash-resumable non-overwriting archival of legacy nonces.sqlite* artifacts.
 */
final class LegacyNonceArchivalManager
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly Win32FsGuardInterface $fsGuard
    ) {
    }

    public function runPhaseBIfNeeded(PDO $uaosPdo, string $legacySqlitePath, ?callable $crashHook = null): void
    {
        $dataState = $this->getMeta($uaosPdo, 'legacy_data_migration_state');
        if ($dataState !== 'DATA_COMMITTED') {
            return;
        }
        $archState = $this->getMeta($uaosPdo, 'legacy_archival_state') ?? 'PENDING_ARCHIVAL';
        if ($archState === 'ARCHIVAL_CONFLICT_HARD_LOCK') {
            throw new NonceMigrationConflictException('HARD_LOCK: Legacy archival conflict requires forensic clearance.', NonceMigrationConflictException::CODE_ARCHIVAL_HARD_LOCK);
        }
        if ($archState === 'ARCHIVED_VERIFIED' && !$this->anyLegacyFileExists($legacySqlitePath)) {
            return;
        }

        $expectedSha = $this->getMeta($uaosPdo, 'legacy_source_main_sha256') ?? '';
        $rowCount = (int)($this->getMeta($uaosPdo, 'legacy_source_row_count') ?? '0');
        $archiveDir = $this->pathResolver->getProjectStateDir() . DIRECTORY_SEPARATOR . 'archive' . DIRECTORY_SEPARATOR . 'nonces-' . substr($expectedSha, 0, 16);
        if (!is_dir($archiveDir)) {
            mkdir($archiveDir, 0755, true);
        }
        $destMain = $archiveDir . DIRECTORY_SEPARATOR . 'nonces.sqlite.migrated.bak';
        $this->reconcileMainArchive($uaosPdo, $legacySqlitePath, $destMain, $expectedSha, $crashHook);
        $this->archiveSidecarsAndFinalize($uaosPdo, $legacySqlitePath, $archiveDir, $expectedSha, $rowCount, $crashHook);
    }

    private function reconcileMainArchive(PDO $uaosPdo, string $srcMain, string $destMain, string $expectedSha, ?callable $crashHook): void
    {
        $srcExists = is_file($srcMain);
        $destExists = is_file($destMain);
        $srcHash = $srcExists ? (string)hash_file('sha256', $srcMain) : null;
        $destHash = $destExists ? (string)hash_file('sha256', $destMain) : null;

        if ((!$srcExists && !$destExists) || ($srcExists && !hash_equals($expectedSha, (string)$srcHash)) || ($destExists && !hash_equals($expectedSha, (string)$destHash))) {
            $this->triggerHardLock($uaosPdo, $srcMain, $destMain, $expectedSha);
        }

        if (!$destExists && $srcExists) {
            if ($crashHook !== null) {
                $crashHook('T3_BEFORE_ARCHIVE_SWAP');
            }
            $this->fsGuard->archiveFileNonOverwriting($srcMain, $destMain, true);
            $verified = (string)hash_file('sha256', $destMain);
            if (!hash_equals($expectedSha, $verified)) {
                $this->triggerHardLock($uaosPdo, $srcMain, $destMain, $expectedSha);
            }
            if ($crashHook !== null) {
                $crashHook('T4_POST_ARCHIVE_PRE_DB_UPDATE');
            }
            $this->setMeta($uaosPdo, 'legacy_archival_state', 'PARTIAL_SIDECARS_ARCHIVED');
        }
    }

    private function archiveSidecarsAndFinalize(PDO $uaosPdo, string $srcMain, string $archiveDir, string $expectedSha, int $rowCount, ?callable $crashHook): void
    {
        foreach (['-wal', '-shm'] as $suffix) {
            $srcSidecar = $srcMain . $suffix;
            $dstSidecar = $archiveDir . DIRECTORY_SEPARATOR . 'nonces.sqlite' . $suffix . '.migrated.bak';
            if (is_file($srcSidecar) && filesize($srcSidecar) > 0 && !is_file($dstSidecar)) {
                $this->fsGuard->archiveFileNonOverwriting($srcSidecar, $dstSidecar, true);
            }
        }
        $manifestPath = $archiveDir . DIRECTORY_SEPARATOR . 'archive-manifest.json';
        if (!is_file($manifestPath)) {
            file_put_contents($manifestPath, json_encode([
                'legacy_source_main_sha256' => $expectedSha,
                'migrated_row_count' => $rowCount,
                'archive_verified_utc' => gmdate('Y-m-d\TH:i:s\Z'),
            ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
            @chmod($manifestPath, 0444);
        }
        if ($crashHook !== null) {
            $crashHook('T5_PRE_SOURCE_CLEANUP');
        }
        foreach (['-wal', '-shm', ''] as $suffix) {
            $path = $srcMain . $suffix;
            if (is_file($path)) {
                @unlink($path);
            }
        }
        $this->setMeta($uaosPdo, 'legacy_archival_state', 'ARCHIVED_VERIFIED');
    }

    private function triggerHardLock(PDO $uaosPdo, string $srcMain, string $destMain, string $expectedSha): never
    {
        $recoveryDir = $this->pathResolver->getProjectAuditRecoveryDir();
        if (!is_dir($recoveryDir)) {
            @mkdir($recoveryDir, 0755, true);
        }
        $ts = gmdate('Ymd\THis\Z');
        if (is_file($srcMain)) {
            @copy($srcMain, $recoveryDir . DIRECTORY_SEPARATOR . "nonces-src.corrupt.{$ts}.evid");
        }
        if (is_file($destMain)) {
            @copy($destMain, $recoveryDir . DIRECTORY_SEPARATOR . "nonces-dest.corrupt.{$ts}.evid");
        }
        $this->setMeta($uaosPdo, 'legacy_archival_state', 'ARCHIVAL_CONFLICT_HARD_LOCK');
        throw new NonceMigrationConflictException(
            "ARCHIVAL_CONFLICT_HARD_LOCK: Hash mismatch or missing archival evidence (expected {$expectedSha}).",
            NonceMigrationConflictException::CODE_ARCHIVAL_HARD_LOCK
        );
    }

    private function anyLegacyFileExists(string $base): bool
    {
        return is_file($base) || is_file($base . '-wal') || is_file($base . '-shm');
    }

    private function getMeta(PDO $pdo, string $key): ?string
    {
        $stmt = $pdo->prepare('SELECT value FROM uaos_schema_meta WHERE key = :k');
        $stmt->execute([':k' => $key]);
        $val = $stmt->fetchColumn();
        return is_string($val) ? $val : null;
    }

    private function setMeta(PDO $pdo, string $key, string $val): void
    {
        $stmt = $pdo->prepare('INSERT OR REPLACE INTO uaos_schema_meta (key, value) VALUES (:k, :v)');
        $stmt->execute([':k' => $key, ':v' => $val]);
    }
}
