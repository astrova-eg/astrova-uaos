<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\Win32FileIdentity;
use UniversalAgentOS\DTO\Win32SwapResult;

/**
 * Native Windows handle inspection and atomic filesystem swap guard (FFI=NO compatible).
 */
interface Win32FsGuardInterface
{
    public function inspectTarget(string $path): Win32FileIdentity;

    public function createNewAtomic(string $parentDir, string $targetPath, string $content): Win32SwapResult;

    public function replaceExistingAtomic(string $targetPath, string $stagedTempPath): Win32SwapResult;

    public function moveAtomic(
        string $sourcePath,
        string $destinationPath,
        string $overwriteMode = 'FAIL_IF_EXISTS'
    ): Win32SwapResult;

    public function deleteQuarantineAtomic(string $targetPath, string $quarantinePath): Win32SwapResult;

    public function archiveFileNonOverwriting(
        string $sourcePath,
        string $destinationPath,
        bool $sealReadOnly = true
    ): Win32SwapResult;
}
