<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Win32;

use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\DTO\Win32FileIdentity;
use UniversalAgentOS\DTO\Win32SwapResult;
use UniversalAgentOS\Exceptions\ToctouConflictException;

/**
 * Invokes compiled native Windows helper bin/win32/uaos-fs-guard.exe via non-shell argv[] proc_open.
 */
final class Win32FsGuard implements Win32FsGuardInterface
{
    private string $helperBinaryPath;

    public function __construct(
        ?string $helperBinaryPath = null,
        private readonly ?string $expectedBinarySha256 = null
    ) {
        $this->helperBinaryPath = $helperBinaryPath
            ?? (dirname(__DIR__, 3) . DIRECTORY_SEPARATOR . 'bin' . DIRECTORY_SEPARATOR . 'win32' . DIRECTORY_SEPARATOR . 'uaos-fs-guard.exe');
    }

    public function inspectTarget(string $path): Win32FileIdentity
    {
        $res = $this->invokeHelper(['inspect', $path]);
        return new Win32FileIdentity(
            canonicalPath: (string)($res['path'] ?? $path),
            exists: (bool)($res['exists'] ?? false),
            isReparsePoint: (bool)($res['is_reparse_point'] ?? false),
            volumeSerialNumber: (int)($res['volume_serial'] ?? 0),
            fileIndexHigh: (int)($res['file_index_high'] ?? 0),
            fileIndexLow: (int)($res['file_index_low'] ?? 0),
            fileSize: (int)($res['file_size'] ?? 0),
            sha256: isset($res['sha256']) && is_string($res['sha256']) ? $res['sha256'] : null,
            osBuildNumber: (int)($res['os_build'] ?? 0)
        );
    }

    public function createNewAtomic(string $parentDir, string $targetPath, string $content): Win32SwapResult
    {
        $tmpPath = $parentDir . DIRECTORY_SEPARATOR . '.uaos_tmp_' . bin2hex(random_bytes(8));
        if (file_put_contents($tmpPath, $content) === false) {
            throw new ToctouConflictException("Failed writing staging temp file: {$tmpPath}");
        }
        try {
            $res = $this->invokeHelper(['create-new', $targetPath, $tmpPath]);
            return $this->toSwapResult($res, $targetPath);
        } finally {
            @unlink($tmpPath);
        }
    }

    public function replaceExistingAtomic(string $targetPath, string $stagedTempPath): Win32SwapResult
    {
        $res = $this->invokeHelper(['replace', $targetPath, $stagedTempPath]);
        return $this->toSwapResult($res, $targetPath);
    }

    public function moveAtomic(string $sourcePath, string $destinationPath, string $overwriteMode = 'FAIL_IF_EXISTS'): Win32SwapResult
    {
        $res = $this->invokeHelper(['move', $sourcePath, $destinationPath, $overwriteMode]);
        return $this->toSwapResult($res, $destinationPath);
    }

    public function deleteQuarantineAtomic(string $targetPath, string $quarantinePath): Win32SwapResult
    {
        $res = $this->invokeHelper(['move', $targetPath, $quarantinePath, 'FAIL_IF_EXISTS']);
        return $this->toSwapResult($res, $targetPath);
    }

    public function archiveFileNonOverwriting(string $sourcePath, string $destinationPath, bool $sealReadOnly = true): Win32SwapResult
    {
        $res = $this->invokeHelper(['archive', $sourcePath, $destinationPath, $sealReadOnly ? '1' : '0']);
        return $this->toSwapResult($res, $destinationPath);
    }

    /**
     * @param array<int, string> $args
     * @return array<string, mixed>
     */
    private function invokeHelper(array $args): array
    {
        if (!is_file($this->helperBinaryPath)) {
            throw new ToctouConflictException(
                "Native helper missing: {$this->helperBinaryPath}",
                ToctouConflictException::CODE_HELPER_UNAVAILABLE
            );
        }
        if ($this->expectedBinarySha256 !== null) {
            $actual = hash_file('sha256', $this->helperBinaryPath);
            if (!is_string($actual) || !hash_equals($this->expectedBinarySha256, $actual)) {
                throw new ToctouConflictException('Native helper SHA-256 verification failed.', ToctouConflictException::CODE_HELPER_UNAVAILABLE);
            }
        }

        $cmd = array_merge([$this->helperBinaryPath], $args);
        $proc = proc_open($cmd, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, null, null, ['bypass_shell' => true]);
        if (!is_resource($proc)) {
            throw new ToctouConflictException('Failed launching uaos-fs-guard.exe.', ToctouConflictException::CODE_HELPER_UNAVAILABLE);
        }
        fclose($pipes[0]);
        $stdout = (string)stream_get_contents($pipes[1]);
        $stderr = (string)stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exit = proc_close($proc);

        $decoded = json_decode(trim($stdout), true);
        if (!is_array($decoded)) {
            throw new ToctouConflictException("Malformed helper output (exit={$exit}): {$stderr}", ToctouConflictException::CODE_HELPER_UNAVAILABLE);
        }
        if (!($decoded['ok'] ?? false)) {
            $errCode = (string)($decoded['error_code'] ?? ToctouConflictException::CODE_BASE_MISMATCH);
            throw new ToctouConflictException((string)($decoded['message'] ?? 'Win32 fs guard error.'), $errCode);
        }
        return $decoded;
    }

    /**
     * @param array<string, mixed> $res
     */
    private function toSwapResult(array $res, string $targetPath): Win32SwapResult
    {
        return new Win32SwapResult(
            succeeded: (bool)($res['ok'] ?? false),
            mechanism: (string)($res['mechanism'] ?? 'unknown'),
            targetPath: (string)($res['target_path'] ?? $targetPath),
            sha256: isset($res['sha256']) && is_string($res['sha256']) ? $res['sha256'] : null,
            win32ErrorCode: (int)($res['win32_err'] ?? 0),
            retries: (int)($res['retries'] ?? 0),
            errorCode: isset($res['error_code']) ? (string)$res['error_code'] : null,
            message: isset($res['message']) ? (string)$res['message'] : null
        );
    }
}
