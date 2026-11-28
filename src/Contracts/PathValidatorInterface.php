<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Strict filesystem path boundary confiner across POSIX and Windows.
 */
interface PathValidatorInterface
{
    /**
     * Validates and returns canonical path confined strictly within project root.
     *
     * @throws \UniversalAgentOS\Exceptions\DirectoryEscapeException If path traverses out of boundary
     * @throws \UniversalAgentOS\Exceptions\GovernanceViolationException If path violates policy
     */
    public function validatePath(string $targetPath, bool $mustExist = true): string;

    /**
     * Validates whether a file write target is permitted, checking boundary and ABSOLUTE_DENY rules.
     */
    public function validateWriteTarget(string $targetPath): string;

    /**
     * Classifies a path into ABSOLUTE_DENY, GATE4_FILE_SENSITIVE, or WORKSPACE_WRITABLE.
     */
    public function classifyPolicyTier(string $path): string;

    /**
     * Checks if a target path points to an ABSOLUTE_DENY or GATE4_FILE_SENSITIVE protected path.
     */
    public function isProtectedPath(string $canonicalPath): bool;

    /**
     * Normalizes a path string (separator normalization, drive letter case folding on Windows).
     */
    public function normalizePath(string $path): string;
}
