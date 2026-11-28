<?php

declare(strict_types=1);

namespace UniversalAgentOS\Persistence;

use PDO;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\PersistenceCorruptionException;

/**
 * Consistent Online Backup API manager adhering to Section 25.1 non-destructive rollback rules.
 */
final class SqliteBackupManager
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver
    ) {
    }

    public function createOnlineBackup(PDO $sourcePdo, string $targetBackupPath): string
    {
        $dir = dirname($targetBackupPath);
        if (!is_dir($dir)) {
            mkdir($dir, 0755, true);
        }
        $tmp = $targetBackupPath . '.' . bin2hex(random_bytes(4)) . '.bak_tmp';
        $stmt = $sourcePdo->prepare('VACUUM INTO :dest');
        $stmt->execute([':dest' => $tmp]);

        $verifyPdo = SqliteWalConnectionFactory::openRawWal($tmp, $this->pathResolver);
        $qc = $verifyPdo->query('PRAGMA quick_check;')->fetchColumn();
        $verifyPdo = null;
        if ($qc !== 'ok') {
            throw new PersistenceCorruptionException("HARD_LOCK: Backup verification failed quick_check ({$qc}).");
        }
        if (file_exists($targetBackupPath)) {
            throw new PersistenceCorruptionException("RECOVERY_HARD_LOCK: Refusing destructive overwrite of existing snapshot '{$targetBackupPath}'.", 'RECOVERY_HARD_LOCK');
        }
        if (!rename($tmp, $targetBackupPath)) {
            throw new PersistenceCorruptionException("Failed sealing online backup '{$targetBackupPath}'.");
        }
        return $targetBackupPath;
    }

    /**
     * Enforces Section 25.1 high-water invariants before permitting snapshot rollback.
     */
    public function assertSafeToRestore(PDO $livePdo, PDO $backupPdo): void
    {
        $liveNonces = (int)$livePdo->query('SELECT COUNT(*) FROM consumed_nonces')->fetchColumn();
        $bakNonces = (int)$backupPdo->query('SELECT COUNT(*) FROM consumed_nonces')->fetchColumn();
        if ($bakNonces < $liveNonces) {
            throw new PersistenceCorruptionException(
                "RECOVERY_HARD_LOCK: Backup holds fewer consumed nonces ({$bakNonces}) than live DB ({$liveNonces}); restore forbidden.",
                'RECOVERY_HARD_LOCK'
            );
        }
        $liveCk = $this->safeCount($livePdo, 'uaos_audit_checkpoints');
        $bakCk = $this->safeCount($backupPdo, 'uaos_audit_checkpoints');
        if ($bakCk < $liveCk) {
            throw new PersistenceCorruptionException(
                "RECOVERY_HARD_LOCK: Backup checkpoint count ({$bakCk}) lags live high-water mark ({$liveCk}).",
                'RECOVERY_HARD_LOCK'
            );
        }
    }

    private function safeCount(PDO $pdo, string $table): int
    {
        $exists = $pdo->query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='{$table}'")->fetchColumn();
        return $exists !== false ? (int)$pdo->query("SELECT COUNT(*) FROM {$table}")->fetchColumn() : 0;
    }
}
