<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Repository;

use UniversalAgentOS\Exceptions\PersistenceCorruptionException;

/**
 * Preserves SQLite forensic evidence under .agent-os/audit/recovery/ and halts fail closed.
 */
final class KnowledgeStoreForensics
{
    public static function quarantineAndHalt(string $dbPath, string $recoveryDir, ?\Throwable $cause = null, string $detail = ''): never
    {
        if (!is_dir($recoveryDir)) {
            @mkdir($recoveryDir, 0755, true);
        }
        $ts = gmdate('Ymd\THis\Z');
        foreach (['', '-wal', '-shm'] as $suffix) {
            $src = $dbPath . $suffix;
            if (is_file($src)) {
                @copy($src, $recoveryDir . DIRECTORY_SEPARATOR . basename($src) . ".corrupt.{$ts}.evid");
            }
        }
        $msg = 'HARD_LOCK: Research index DB corruption detected' . ($detail !== '' ? ": {$detail}" : '');
        throw new PersistenceCorruptionException($msg, 'HARD_LOCK', 0, $cause);
    }
}
