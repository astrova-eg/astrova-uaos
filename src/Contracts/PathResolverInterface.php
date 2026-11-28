<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Dual-path locator resolving immutable package resources and host workspace layouts.
 */
interface PathResolverInterface
{
    public function getPackageResourcesDir(): string;

    public function getProjectRootDir(): string;

    public function getProjectStorageDir(): string;

    public function getProjectConfigDir(): string;

    public function getProjectStateDir(): string;

    public function getProjectReportsDir(): string;

    public function getProjectAuthorizationsDir(): string;

    public function getProjectAuditDir(): string;

    public function getProjectAuditRunsDir(): string;

    public function getProjectAuditRecoveryDir(): string;

    public function getProjectLocksDir(): string;

    public function getProjectPublicSecretsDir(): string;

    public function getProjectHash(): string;

    public function getProjectSha256(): string;

    public function getProgramDataProjectDir(): string;

    public function resolveProjectPath(string $relativePath): string;

    public function resolveResourcePath(string $relativeResource): string;
}
