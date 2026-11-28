<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bootstrap\Registrars;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\CommandPolicyInterface;
use UniversalAgentOS\Contracts\EvidenceCollectorInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\NonceStoreInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface;
use UniversalAgentOS\Contracts\SodPolicyInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Governance\Authority\AgentRoleIndex;
use UniversalAgentOS\Governance\Authority\AuthorityMatrixLoader;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Governance\SoD\SodPolicyValidator;
use UniversalAgentOS\Runtime\Bootstrap\RuntimeRoleMode;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeContainer;
use UniversalAgentOS\Security\Command\CommandPolicyValidator;
use UniversalAgentOS\Security\EvidenceCollector;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToctouCommitGuard;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;

/**
 * Registers verifier-only Ed25519 custody, Authority/SoD PDPs, CommandPolicy, and ToolGateway (REM-B-03).
 */
final class SecurityRegistrar
{
    public function register(UaosRuntimeContainer $container, RuntimeRoleMode $role): void
    {
        $container->singleton(PathValidatorInterface::class, static fn (UaosRuntimeContainer $c): object => new PathValidator($c->get(PathResolverInterface::class)));
        $container->singleton(VerificationKeyProviderInterface::class, static fn (UaosRuntimeContainer $c): object => new PinnedEd25519KeyProvider($c->get(PathResolverInterface::class)));
        $container->singleton(NonceStoreInterface::class, static fn (UaosRuntimeContainer $c): object => new PersistentNonceStore($c->get(PathResolverInterface::class), $c->get(Win32FsGuardInterface::class)));
        $container->singleton(AuthorityMatrixLoader::class, static fn (UaosRuntimeContainer $c): object => new AuthorityMatrixLoader($c->get(PathResolverInterface::class)));
        $container->singleton(AgentRoleIndex::class, static fn (UaosRuntimeContainer $c): object => new AgentRoleIndex($c->get(PathResolverInterface::class), $c->get(AuthorityMatrixLoader::class)));
        $container->singleton(AuthorityPolicyInterface::class, static fn (UaosRuntimeContainer $c): object => new AuthorityPolicyValidator($c->get(PathResolverInterface::class), $c->get(AuditLogWriterInterface::class), $c->get(AuthorityMatrixLoader::class), $c->get(AgentRoleIndex::class)));
        $container->singleton(SodPolicyInterface::class, static fn (UaosRuntimeContainer $c): object => new SodPolicyValidator($c->get(PathResolverInterface::class), $c->get(AuditLogWriterInterface::class), null, $c->get(AgentRoleIndex::class)));
        $container->singleton(Gate4VerifierInterface::class, static fn (UaosRuntimeContainer $c): object => new Gate4Verifier($c->get(PathResolverInterface::class), $c->get(NonceStoreInterface::class), $c->get(PathValidatorInterface::class), $c->get(VerificationKeyProviderInterface::class), $c->get(AuditLogWriterInterface::class)));
        $container->singleton(EvidenceCollectorInterface::class, static fn (UaosRuntimeContainer $c): object => new EvidenceCollector($c->get(PathResolverInterface::class), $c->get(AuditLogWriterInterface::class)));

        if (!$role->canExecuteOrchestration()) {
            return;
        }
        $container->singleton(CommandPolicyInterface::class, static fn (UaosRuntimeContainer $c): object => new CommandPolicyValidator(
            $c->get(PathResolverInterface::class),
            $c->get(PathValidatorInterface::class),
            $c->get(AuthorityPolicyInterface::class),
            $c->get(Gate4VerifierInterface::class),
            $c->get(AuditLogWriterInterface::class)
        ));
        $container->singleton(ToctouCommitGuard::class, static fn (UaosRuntimeContainer $c): object => new ToctouCommitGuard(
            $c->get(PathResolverInterface::class),
            $c->get(Win32FsGuardInterface::class),
            $c->get(NonceStoreInterface::class),
            $c->get(TaskRunRepositoryInterface::class),
            $c->get(AuditLogWriterInterface::class)
        ));
        $container->singleton(ToolGatewayInterface::class, static fn (UaosRuntimeContainer $c): object => ToolGatewayFactory::build(
            $c->get(PathResolverInterface::class),
            $c->get(PathValidatorInterface::class),
            $c->get(Gate4VerifierInterface::class),
            $c->get(AuditLogWriterInterface::class),
            $c->get(NonceStoreInterface::class),
            $c->get(Win32FsGuardInterface::class)
        ));
    }
}
