<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bootstrap;

use Closure;
use UniversalAgentOS\Contracts\UaosRuntimeContainerInterface;
use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;
use UniversalAgentOS\Exceptions\KeyConfigurationException;

/**
 * Framework-independent role-scoped container explicitly rejecting SigningKeyProvider bindings (REM-B-03).
 */
final class UaosRuntimeContainer implements UaosRuntimeContainerInterface
{
    /** @var array<string, Closure(self): object> */
    private array $factories = [];

    /** @var array<string, object> */
    private array $instances = [];

    /** @var array<int, Closure(): void> */
    private array $shutdownCallbacks = [];

    public function __construct(
        private readonly RuntimeRoleMode $roleMode,
        private readonly string $projectRoot
    ) {
    }

    public function singleton(string $serviceId, Closure $factory): void
    {
        $this->assertAllowedBinding($serviceId);
        $this->factories[$serviceId] = $factory;
    }

    public function setInstance(string $serviceId, object $instance): void
    {
        $this->assertAllowedBinding($serviceId);
        $this->instances[$serviceId] = $instance;
    }

    public function onShutdown(Closure $callback): void
    {
        $this->shutdownCallbacks[] = $callback;
    }

    public function get(string $serviceId): object
    {
        if (isset($this->instances[$serviceId])) {
            return $this->instances[$serviceId];
        }
        if (!isset($this->factories[$serviceId])) {
            throw new EnvironmentIncompatibleException("Service '{$serviceId}' is unavailable in role '{$this->roleMode->value}'.");
        }
        $instance = ($this->factories[$serviceId])($this);
        if (str_contains(get_class($instance), 'SigningKeyProvider')) {
            throw new KeyConfigurationException('FORBIDDEN_RUNTIME_KEY_BINDING: Runtime containers must NEVER hold private signing keys.');
        }
        return $this->instances[$serviceId] = $instance;
    }

    public function has(string $serviceId): bool
    {
        return isset($this->instances[$serviceId]) || isset($this->factories[$serviceId]);
    }

    public function getRole(): string
    {
        return $this->roleMode->value;
    }

    public function getProjectRoot(): string
    {
        return $this->projectRoot;
    }

    public function shutdown(): void
    {
        foreach ($this->shutdownCallbacks as $cb) {
            $cb();
        }
        $this->instances = [];
    }

    private function assertAllowedBinding(string $serviceId): void
    {
        if (str_contains(strtolower($serviceId), 'signingkeyprovider')) {
            throw new KeyConfigurationException("FORBIDDEN_RUNTIME_KEY_BINDING: SigningKeyProvider '{$serviceId}' prohibited inside UAOS runtime.");
        }
    }
}
