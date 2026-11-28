<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

use UniversalAgentOS\DTO\UaosBootConfig;

/**
 * Single authoritative framework-independent composition factory across CLI, runner, audit, and dev UI roles.
 */
interface UaosRuntimeFactoryInterface
{
    /**
     * @param array<string, mixed> $options
     * @throws \UniversalAgentOS\Exceptions\EnvironmentIncompatibleException
     */
    public function createContainer(
        string $role,
        string $projectRoot,
        array $options = []
    ): UaosRuntimeContainerInterface;

    /**
     * @throws \UniversalAgentOS\Exceptions\EnvironmentIncompatibleException
     */
    public function boot(UaosBootConfig $config): UaosRuntimeContainerInterface;
}
