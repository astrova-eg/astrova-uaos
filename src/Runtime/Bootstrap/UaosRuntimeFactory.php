<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bootstrap;

use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\UaosRuntimeContainerInterface;
use UniversalAgentOS\Contracts\UaosRuntimeFactoryInterface;
use UniversalAgentOS\DTO\UaosBootConfig;
use UniversalAgentOS\Exceptions\EnvironmentIncompatibleException;
use UniversalAgentOS\Runtime\Bootstrap\Registrars\ExecutionRegistrar;
use UniversalAgentOS\Runtime\Bootstrap\Registrars\GovernanceRegistrar;
use UniversalAgentOS\Runtime\Bootstrap\Registrars\PersistenceRegistrar;
use UniversalAgentOS\Runtime\Bootstrap\Registrars\ResearchRegistrar;
use UniversalAgentOS\Runtime\Bootstrap\Registrars\SecurityRegistrar;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Doctor\EnvironmentSecurityInspector;

/**
 * Single authoritative UAOS-only composition root enforcing x64, extensions, role isolation,
 * and zero runtime SigningKeyProvider bindings (REM-B-03).
 */
final class UaosRuntimeFactory implements UaosRuntimeFactoryInterface
{
    private const REQUIRED_EXTENSIONS = ['json', 'mbstring', 'sodium', 'pdo_sqlite', 'intl', 'curl'];

    public function __construct(
        private readonly PersistenceRegistrar $persistence = new PersistenceRegistrar(),
        private readonly SecurityRegistrar $security = new SecurityRegistrar(),
        private readonly GovernanceRegistrar $governance = new GovernanceRegistrar(),
        private readonly ResearchRegistrar $research = new ResearchRegistrar(),
        private readonly ExecutionRegistrar $execution = new ExecutionRegistrar()
    ) {
    }

    public function createContainer(string $role, string $projectRoot, array $options = []): UaosRuntimeContainerInterface
    {
        return $this->boot(new UaosBootConfig(
            role: $role,
            projectRoot: $projectRoot,
            programDataBaseDir: isset($options['program_data_base_dir']) && is_string($options['program_data_base_dir']) ? $options['program_data_base_dir'] : null,
            strictSecurity: (bool)($options['strict_security'] ?? true),
            options: $options
        ));
    }

    public function boot(UaosBootConfig $config): UaosRuntimeContainerInterface
    {
        $this->assertEnvironmentCompatible($config->options);
        $roleMode = RuntimeRoleMode::fromString($config->role);
        $container = new UaosRuntimeContainer($roleMode, $config->projectRoot);
        $container->setInstance(UaosBootConfig::class, $config);

        if ($roleMode === RuntimeRoleMode::DEV_SUBMITTER) {
            $container->singleton(PathResolverInterface::class, static fn (): object => new PathResolver(projectRootDir: $config->projectRoot, programDataBaseDir: $config->programDataBaseDir));
            $container->singleton(EnvironmentSecurityInspector::class, static fn (): object => new EnvironmentSecurityInspector());
            $container->singleton(\UniversalAgentOS\Contracts\WindowsRunnerBridgeInterface::class, static function (UaosRuntimeContainer $c) use ($config): object {
                $r = $c->get(PathResolverInterface::class);
                $ipc = isset($config->options['ipc_secrets_dir']) && is_string($config->options['ipc_secrets_dir']) ? $config->options['ipc_secrets_dir'] : null;
                $tr = isset($config->options['bridge_transport']) && is_callable($config->options['bridge_transport']) ? $config->options['bridge_transport'] : null;
                return new \UniversalAgentOS\Runtime\Bridge\RunnerBridgeClient($r, new \UniversalAgentOS\Security\Keys\M2mHmacKeyProvider($r, $ipc), $tr);
            });
            return $container;
        }

        if (isset($config->options['trust_anchor']) && $config->options['trust_anchor'] instanceof AuditTrustAnchorInterface) {
            $container->setInstance(AuditTrustAnchorInterface::class, $config->options['trust_anchor']);
        }

        $this->persistence->register($container, $config);
        $this->security->register($container, $roleMode);
        $this->governance->register($container, $roleMode);

        if ($roleMode->canExecuteOrchestration()) {
            $this->research->register($container, $config->options);
            $this->execution->register($container, $roleMode, $config->options);
        }

        return $container;
    }

    /** @param array<string, mixed> $options */
    private function assertEnvironmentCompatible(array $options): void
    {
        $intSize = (int)($options['php_int_size_override'] ?? PHP_INT_SIZE);
        if ($intSize < 8 || PHP_VERSION_ID < 80200) {
            throw new EnvironmentIncompatibleException('UAOS requires 64-bit PHP >= 8.2.0 runtime environment.');
        }
        $missing = [];
        foreach (self::REQUIRED_EXTENSIONS as $ext) {
            if (!extension_loaded($ext)) {
                $missing[] = $ext;
            }
        }
        if ($missing !== []) {
            throw new EnvironmentIncompatibleException('Missing required PHP extensions: ' . implode(', ', $missing));
        }
    }
}
