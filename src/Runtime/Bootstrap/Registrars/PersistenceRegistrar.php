<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bootstrap\Registrars;

use PDO;
use UniversalAgentOS\Audit\AuditChainVerifier;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Audit\Outbox\AuditOutboxDispatcher;
use UniversalAgentOS\Audit\Outbox\ResultAuditReconciler;
use UniversalAgentOS\Contracts\Audit\AuditOutboxDispatcherInterface;
use UniversalAgentOS\Contracts\Audit\ResultAuditReconcilerInterface;
use UniversalAgentOS\Contracts\AuditChainVerifierInterface;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuditTrustAnchorInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\DTO\UaosBootConfig;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeContainer;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Win32\Win32FsGuard;

/**
 * Registers workspace layout resolution, WAL SQLite v2 state, audit chain, and transactional outbox (REM-B-03).
 */
final class PersistenceRegistrar
{
    public function register(UaosRuntimeContainer $container, UaosBootConfig $config): void
    {
        $container->singleton(PathResolverInterface::class, static fn (): object => new PathResolver(
            projectRootDir: $config->projectRoot,
            programDataBaseDir: $config->programDataBaseDir
        ));
        $container->singleton(Win32FsGuardInterface::class, static fn (): object => new Win32FsGuard());
        $container->singleton(SqliteSchemaManager::class, static fn (UaosRuntimeContainer $c): object => new SqliteSchemaManager(
            $c->get(PathResolverInterface::class),
            fsGuard: $c->get(Win32FsGuardInterface::class)
        ));
        $container->singleton(PDO::class, static function (UaosRuntimeContainer $c): object {
            /** @var SqliteSchemaManager $mgr */
            $mgr = $c->get(SqliteSchemaManager::class);
            return $mgr->upgradeToV2();
        });
        $container->singleton(TaskRunRepositoryInterface::class, static fn (UaosRuntimeContainer $c): object => new SqliteTaskRunRepository($c->get(PDO::class)));
        $container->singleton(AuditLogWriterInterface::class, static fn (UaosRuntimeContainer $c): object => new JsonlAuditLogWriter($c->get(PathResolverInterface::class)));
        $container->singleton(AuditChainVerifierInterface::class, static fn (UaosRuntimeContainer $c): object => new AuditChainVerifier($c->get(PathResolverInterface::class)));
        $container->singleton(AuditOutboxDispatcherInterface::class, static fn (UaosRuntimeContainer $c): object => new AuditOutboxDispatcher(
            $c->get(PDO::class),
            $c->get(AuditLogWriterInterface::class),
            $c->get(AuditChainVerifierInterface::class),
            $c->has(AuditTrustAnchorInterface::class) ? $c->get(AuditTrustAnchorInterface::class) : null
        ));
        $container->singleton(ResultAuditReconcilerInterface::class, static fn (UaosRuntimeContainer $c): object => new ResultAuditReconciler(
            $c->get(PDO::class),
            $c->get(AuditChainVerifierInterface::class),
            $c->has(AuditTrustAnchorInterface::class) ? $c->get(AuditTrustAnchorInterface::class) : null
        ));
    }
}
