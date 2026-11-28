<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Exceptions\PathResolutionException;

/**
 * Dual-path locator resolving immutable package resources and mutable host project workspace.
 */
class PathResolver implements PathResolverInterface
{
    private string $packageResourcesDir;
    private string $projectRootDir;
    private string $projectSha256;
    private string $programDataBaseDir;

    public function __construct(
        ?string $packageResourcesDir = null,
        ?string $projectRootDir = null,
        ?string $programDataBaseDir = null
    ) {
        $packageBase = dirname(__DIR__, 2);
        $this->packageResourcesDir = $packageResourcesDir !== null
            ? $this->canonicalizeExistingDir($packageResourcesDir, 'Package resources directory')
            : ProjectPathLayout::detectPackageResourcesDir($packageBase);

        $this->projectRootDir = $projectRootDir !== null
            ? $this->canonicalizeExistingDir($projectRootDir, 'Host project root directory')
            : ProjectPathLayout::detectProjectRootDir($packageBase);

        $this->projectSha256 = ProjectPathLayout::computeProjectSha256($this->projectRootDir);
        $this->programDataBaseDir = $programDataBaseDir ?? ProjectPathLayout::defaultProgramDataBase();
    }

    public function getPackageResourcesDir(): string { return $this->packageResourcesDir; }
    public function getProjectRootDir(): string { return $this->projectRootDir; }
    public function getProjectStorageDir(): string { return $this->projectRootDir . DIRECTORY_SEPARATOR . '.agent-os'; }
    public function getProjectConfigDir(): string { return $this->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'config'; }
    public function getProjectStateDir(): string { return $this->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'state'; }
    public function getProjectReportsDir(): string { return $this->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'reports'; }
    public function getProjectAuthorizationsDir(): string { return $this->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'authorizations'; }
    public function getProjectAuditDir(): string { return $this->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'audit'; }
    public function getProjectAuditRunsDir(): string { return $this->getProjectAuditDir() . DIRECTORY_SEPARATOR . 'runs'; }
    public function getProjectAuditRecoveryDir(): string { return $this->getProjectAuditDir() . DIRECTORY_SEPARATOR . 'recovery'; }
    public function getProjectLocksDir(): string { return $this->getProjectStateDir() . DIRECTORY_SEPARATOR . 'locks'; }
    public function getProjectPublicSecretsDir(): string { return $this->getProjectStorageDir() . DIRECTORY_SEPARATOR . '.secrets' . DIRECTORY_SEPARATOR . 'public'; }
    public function getProjectSha256(): string { return $this->projectSha256; }
    public function getProjectHash(): string { return substr($this->projectSha256, 0, 16); }

    public function getProgramDataProjectDir(): string
    {
        return rtrim($this->programDataBaseDir, "\\/") . DIRECTORY_SEPARATOR . $this->getProjectHash();
    }

    public function resolveProjectPath(string $relativePath): string
    {
        $trimmed = ltrim(str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $relativePath), DIRECTORY_SEPARATOR);
        return $this->projectRootDir . DIRECTORY_SEPARATOR . $trimmed;
    }

    public function resolveResourcePath(string $relativeResource): string
    {
        $trimmed = ltrim(str_replace(['/', '\\'], DIRECTORY_SEPARATOR, $relativeResource), DIRECTORY_SEPARATOR);
        $full = $this->packageResourcesDir . DIRECTORY_SEPARATOR . $trimmed;
        if (!file_exists($full)) {
            throw new PathResolutionException("Resource not found: {$trimmed}");
        }
        return realpath($full) ?: $full;
    }

    private function canonicalizeExistingDir(string $path, string $label): string
    {
        if (!is_dir($path)) {
            throw new PathResolutionException("{$label} does not exist: {$path}");
        }
        $real = realpath($path);
        if ($real === false) {
            throw new PathResolutionException("{$label} could not be resolved: {$path}");
        }
        return $real;
    }
}
