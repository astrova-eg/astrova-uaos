<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Gateway;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\NonceStoreInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Exceptions\ToctouConflictException;
use UniversalAgentOS\Security\Gate4Response;

/**
 * Coordinates S1-S4 handle-verified Win32 TOCTOU state transitions for writes, deletes, and moves (REM-E-04).
 */
final class ToctouCommitGuard
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver, private readonly Win32FsGuardInterface $fsGuard,
        private readonly NonceStoreInterface $nonceStore, private readonly TaskRunRepositoryInterface $taskRuns,
        private readonly AuditLogWriterInterface $auditWriter
    ) {}

    /** @return array{sha256: string, bytes: int, mechanism: string} */
    public function commitWrite(string $target, string $rel, string $bytes, ?Gate4Response $gate4, ?string $expectedBase, string $mode, string $runId): array
    {
        $lockFp = $this->acquireLocks([$this->lockName($rel)]);
        try {
            $baseHash = $this->verifyS1Target($target, $mode, $expectedBase);
            $nonce = $this->armS2($gate4, $target, $baseHash, hash('sha256', $bytes), $mode, $runId);
            $dir = dirname($target);
            if (!is_dir($dir)) { mkdir($dir, 0755, true); }
            $tmp = $dir . DIRECTORY_SEPARATOR . '.uaos_tmp_' . bin2hex(random_bytes(8));
            if (file_put_contents($tmp, $bytes) === false) { throw new ToctouConflictException("Failed staging temp file for '{$rel}'."); }
            try {
                $mech = $this->runPlatformOp(
                    fn (): string => $mode === 'CREATE_NEW' ? $this->fsGuard->createNewAtomic($dir, $target, $bytes)->mechanism : $this->fsGuard->replaceExistingAtomic($target, $tmp)->mechanism,
                    static fn (): string => rename($tmp, $target) ? 'posix_rename' : throw new ToctouConflictException("Atomic rename failed on '{$rel}'.")
                );
            } finally { if (is_file($tmp)) { @unlink($tmp); } }
            $actualSha = (string)hash_file('sha256', $target);
            if (!hash_equals(hash('sha256', $bytes), $actualSha)) { throw new ToctouConflictException("Post-commit S4 SHA-256 mismatch on '{$rel}'."); }
            $this->finalizeS4($nonce, $runId, 'MUTATION_COMMITTED', ['path' => $rel, 'sha256' => $actualSha, 'mechanism' => $mech]);
            return ['sha256' => $actualSha, 'bytes' => strlen($bytes), 'mechanism' => $mech];
        } finally { $this->releaseLocks($lockFp); }
    }

    /** @return array{quarantine_path: string, mechanism: string} */
    public function commitDelete(string $target, string $rel, ?Gate4Response $gate4, string $runId): array
    {
        $lockFp = $this->acquireLocks([$this->lockName($rel)]);
        try {
            $baseHash = $this->verifyS1Target($target, 'REPLACE_EXISTING', null);
            $nonce = $this->armS2($gate4, $target, $baseHash, '', 'DELETE', $runId);
            $quarantine = $this->pathResolver->getProjectAuditRecoveryDir() . DIRECTORY_SEPARATOR . 'deleted_' . bin2hex(random_bytes(6)) . '_' . basename($target);
            if (!is_dir(dirname($quarantine))) { mkdir(dirname($quarantine), 0755, true); }
            $mech = $this->runPlatformOp(
                fn (): string => $this->fsGuard->deleteQuarantineAtomic($target, $quarantine)->mechanism,
                static fn (): string => rename($target, $quarantine) ? 'posix_quarantine_rename' : throw new ToctouConflictException("Delete failed on '{$rel}'.")
            );
            $this->finalizeS4($nonce, $runId, 'MUTATION_DELETED', ['path' => $rel, 'quarantine' => basename($quarantine), 'mechanism' => $mech]);
            return ['quarantine_path' => $quarantine, 'mechanism' => $mech];
        } finally { $this->releaseLocks($lockFp); }
    }

    /** @return array{sha256: string, mechanism: string} */
    public function commitMove(string $src, string $srcRel, string $dst, string $dstRel, ?Gate4Response $gate4, string $runId): array
    {
        $locks = $this->acquireLocks([$this->lockName($srcRel), $this->lockName($dstRel)]);
        try {
            $srcHash = $this->verifyS1Target($src, 'REPLACE_EXISTING', null);
            $this->verifyS1Target($dst, 'CREATE_NEW', null);
            $nonce = $this->armS2($gate4, $dst, 'NEW_FILE', $srcHash, 'MOVE', $runId);
            if (!is_dir(dirname($dst))) { mkdir(dirname($dst), 0755, true); }
            $mech = $this->runPlatformOp(
                fn (): string => $this->fsGuard->moveAtomic($src, $dst, 'FAIL_IF_EXISTS')->mechanism,
                static fn (): string => rename($src, $dst) ? 'posix_move' : throw new ToctouConflictException("Move failed '{$srcRel}' -> '{$dstRel}'.")
            );
            $actual = (string)hash_file('sha256', $dst);
            $this->finalizeS4($nonce, $runId, 'MUTATION_MOVED', ['src' => $srcRel, 'dst' => $dstRel, 'sha256' => $actual, 'mechanism' => $mech]);
            return ['sha256' => $actual, 'mechanism' => $mech];
        } finally { $this->releaseLocks($locks); }
    }

    /** @param callable():string $winOp @param callable():string $posixOp */
    private function runPlatformOp(callable $winOp, callable $posixOp): string { return PHP_OS_FAMILY === 'Windows' ? $winOp() : $posixOp(); }

    public function verifyS1Target(string $target, string $mode, ?string $expectedBase): string
    {
        if (PHP_OS_FAMILY === 'Windows') {
            $id = $this->fsGuard->inspectTarget($target);
            if ($id->isReparsePoint) { throw new ToctouConflictException("REPARSE_POINT_DENIED: '{$target}'.", ToctouConflictException::CODE_REPARSE_DENIED); }
            [$exists, $actual] = [$id->exists, $id->exists ? (string)($id->sha256 ?? '') : 'NEW_FILE'];
        } else {
            if (is_link($target)) { throw new ToctouConflictException('Symlink target rejected.', ToctouConflictException::CODE_REPARSE_DENIED); }
            $exists = file_exists($target);
            $actual = $exists ? (string)hash_file('sha256', $target) : 'NEW_FILE';
        }
        if ($mode === 'CREATE_NEW' && $exists) { throw new ToctouConflictException('CREATE_NEW target unexpectedly exists.'); }
        if ($mode !== 'CREATE_NEW' && !$exists) { throw new ToctouConflictException('REPLACE_EXISTING target missing.'); }
        if ($expectedBase !== null && $expectedBase !== '' && !hash_equals(strtolower($expectedBase), strtolower($actual))) { throw new ToctouConflictException('S1 base file hash mismatch.'); }
        return $actual;
    }

    private function armS2(?Gate4Response $gate4, string $target, string $baseHash, string $payloadSha, string $mode, string $runId): ?string
    {
        $nonce = $gate4?->nonce;
        if ($nonce === null || $nonce === '') { return null; }
        $recDir = $this->pathResolver->getProjectAuditRecoveryDir();
        if (!is_dir($recDir)) { mkdir($recDir, 0755, true); }
        file_put_contents($recDir . DIRECTORY_SEPARATOR . "arm_{$nonce}.json", json_encode(['nonce' => $nonce, 'target_path' => $target, 'expected_base_hash' => $baseHash, 'payload_sha256' => $payloadSha, 'mode' => $mode], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR));
        $this->nonceStore->finalizeCommit($nonce, 'ARMED_PENDING_COMMIT');
        $this->auditWriter->appendEvent($runId, 'MUTATION_ARMED', ['nonce' => $nonce, 'mode' => $mode]);
        return $nonce;
    }

    /** @param array<string, mixed> $details */
    private function finalizeS4(?string $nonce, string $runId, string $eventType, array $details): void
    {
        $this->auditWriter->appendEvent($runId, $eventType, $details);
        $this->taskRuns->setSystemFlag('last_mutation_utc', gmdate('Y-m-d\TH:i:s\Z'));
        if ($nonce === null || $nonce === '') { return; }
        $this->nonceStore->finalizeCommit($nonce, 'COMMITTED');
        $armFile = $this->pathResolver->getProjectAuditRecoveryDir() . DIRECTORY_SEPARATOR . "arm_{$nonce}.json";
        if (is_file($armFile)) { @unlink($armFile); }
    }

    private function lockName(string $rel): string { return hash('sha256', strtolower(str_replace('\\', '/', $rel))) . '.lock'; }

    /** @param array<int, string> $names @return array<int, resource> */
    private function acquireLocks(array $names): array
    {
        $names = array_values(array_unique($names)); sort($names, SORT_STRING);
        $dir = $this->pathResolver->getProjectLocksDir();
        if (!is_dir($dir)) { mkdir($dir, 0755, true); }
        $handles = [];
        foreach ($names as $n) {
            $fp = @fopen($dir . DIRECTORY_SEPARATOR . $n, 'cb');
            if ($fp === false || !flock($fp, LOCK_EX)) { if ($fp !== false) { fclose($fp); } $this->releaseLocks($handles); throw new ToctouConflictException("LOCK_TIMEOUT acquiring '{$n}'."); }
            $handles[] = $fp;
        }
        return $handles;
    }

    /** @param array<int, resource> $handles */
    private function releaseLocks(array $handles): void { foreach (array_reverse($handles) as $fp) { flock($fp, LOCK_UN); fclose($fp); } }
}
