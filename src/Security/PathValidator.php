<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\DTO\PathPolicyClass;
use UniversalAgentOS\Exceptions\DirectoryEscapeException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;

/**
 * Strict canonical filesystem boundary confiner enforcing B-05 policy precedence and ancestor link checks.
 */
class PathValidator implements PathValidatorInterface
{
    private string $projectRoot;

    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly ?Win32FsGuardInterface $fsGuard = null,
        private readonly Win32PathSafetyGuard $safetyGuard = new Win32PathSafetyGuard(),
        private readonly PathPolicyClassifier $classifier = new PathPolicyClassifier()
    ) {
        $this->projectRoot = $this->normalizePath($pathResolver->getProjectRootDir());
    }

    public function validatePath(string $targetPath, bool $mustExist = true): string
    {
        $this->safetyGuard->assertSafeLexical($targetPath);
        $normalized = $this->normalizePath($targetPath);
        if (!$this->isAbsolutePath($normalized)) {
            $normalized = $this->projectRoot . '/' . ltrim($normalized, '/');
        }
        $normalized = $this->safetyGuard->resolveLexicalNormalized($normalized);
        $this->assertConfinedWithinRoot($normalized, $targetPath);
        $this->assertNoReparseOrSymlinkEscape($normalized, $targetPath);

        if (file_exists($normalized)) {
            $real = realpath($normalized);
            if ($real === false) {
                throw new DirectoryEscapeException("Failed resolving canonical path: {$targetPath}");
            }
            $canonical = $this->normalizePath($real);
            $this->assertConfinedWithinRoot($canonical, $targetPath);
            return $canonical;
        }
        if ($mustExist) {
            throw new DirectoryEscapeException("Target path does not exist: {$targetPath}");
        }

        $canonicalAncestor = $this->resolveNearestAncestor($normalized);
        $this->assertConfinedWithinRoot($canonicalAncestor, $targetPath);
        return $normalized;
    }

    public function validateWriteTarget(string $targetPath): string
    {
        $canonical = $this->validatePath($targetPath, false);
        $tier = $this->classifyPolicyTier($canonical);
        if ($tier === PathPolicyClass::ABSOLUTE_DENY) {
            throw new GovernanceViolationException("ABSOLUTE_PATH_DENIED: Write rejected on '{$targetPath}'.");
        }
        if ($tier === PathPolicyClass::GATE4_FILE_SENSITIVE) {
            throw new GovernanceViolationException("Write operation rejected on protected Gate 4 sensitive path: {$targetPath}");
        }
        return $canonical;
    }

    public function classifyPolicyTier(string $path): string
    {
        $canonical = $this->validatePath($path, false);
        $rel = $canonical === $this->projectRoot
            ? ''
            : ltrim(substr($canonical, strlen($this->projectRoot)), '/');
        return $this->classifier->classifyRelative($rel);
    }

    public function isProtectedPath(string $canonicalPath): bool
    {
        $tier = $this->classifyPolicyTier($canonicalPath);
        return $tier !== PathPolicyClass::WORKSPACE_WRITABLE;
    }

    public function normalizePath(string $path): string
    {
        return $this->safetyGuard->normalizePath($path);
    }

    private function isAbsolutePath(string $path): bool
    {
        return str_starts_with($path, '/') || preg_match('/^[a-zA-Z]:\//', $path) === 1;
    }

    private function assertConfinedWithinRoot(string $canonical, string $original): void
    {
        if ($canonical !== $this->projectRoot && !str_starts_with($canonical, $this->projectRoot . '/')) {
            throw new DirectoryEscapeException(
                "Path boundary escape detected: '{$original}' resolves to '{$canonical}' outside '{$this->projectRoot}'"
            );
        }
    }

    private function assertNoReparseOrSymlinkEscape(string $normalized, string $original): void
    {
        $rel = ltrim(substr($normalized, strlen($this->projectRoot)), '/');
        $cursor = $this->projectRoot;
        foreach (explode('/', $rel) as $seg) {
            if ($seg === '') {
                continue;
            }
            $cursor .= '/' . $seg;
            if (!file_exists($cursor) && !is_link($cursor)) {
                break;
            }
            if (is_link($cursor)) {
                throw new DirectoryEscapeException("Symlink/junction segment prohibited in path: {$original}");
            }
            if ($this->fsGuard !== null) {
                $id = $this->fsGuard->inspectTarget($cursor);
                if ($id->isReparsePoint) {
                    throw new DirectoryEscapeException("REPARSE_POINT_DENIED: Win32 reparse point in path: {$original}");
                }
            }
        }
    }

    private function resolveNearestAncestor(string $path): string
    {
        $current = dirname($path);
        while ($current !== '' && $current !== '.' && $current !== '/') {
            if (file_exists($current)) {
                $real = realpath($current);
                if ($real !== false) {
                    return $this->normalizePath($real);
                }
            }
            $parent = dirname($current);
            if ($parent === $current) {
                break;
            }
            $current = $parent;
        }
        return $this->projectRoot;
    }
}
