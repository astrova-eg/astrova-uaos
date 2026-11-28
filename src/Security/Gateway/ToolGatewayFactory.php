<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Gateway;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\NonceStoreInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\Contracts\Win32FsGuardInterface;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Persistence\SqliteSchemaManager;
use UniversalAgentOS\Persistence\SqliteTaskRunRepository;
use UniversalAgentOS\Security\Command\CommandPolicyValidator;
use UniversalAgentOS\Security\Command\ProcessRunner;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\PreWrite\PreWriteContentGuard;
use UniversalAgentOS\Security\ToolGateway;
use UniversalAgentOS\Security\Win32\Win32FsGuard;

/**
 * Constructs canonical non-null ToolGateway instances wiring all security, audit, and TOCTOU collaborators.
 */
final class ToolGatewayFactory
{
    public static function build(
        PathResolverInterface $resolver,
        PathValidatorInterface $pathValidator,
        ?Gate4VerifierInterface $gate4 = null,
        ?AuditLogWriterInterface $audit = null,
        ?NonceStoreInterface $nonceStore = null,
        ?Win32FsGuardInterface $fsGuard = null
    ): ToolGateway {
        $guard = $fsGuard ?? new Win32FsGuard();
        $auditWriter = $audit ?? new JsonlAuditLogWriter($resolver);
        $nonces = $nonceStore ?? new PersistentNonceStore($resolver, $guard);
        $keyProvider = new PinnedEd25519KeyProvider($resolver);
        $verifier = $gate4 ?? new Gate4Verifier($resolver, $nonces, $pathValidator, $keyProvider, $auditWriter);
        $authority = new AuthorityPolicyValidator($resolver, $auditWriter);
        $cmdPolicy = new CommandPolicyValidator($resolver, $pathValidator, $authority, $verifier, $auditWriter);
        $runner = new ProcessRunner($auditWriter);
        $preWrite = new PreWriteContentGuard();
        $pdo = (new SqliteSchemaManager($resolver, null, $guard))->upgradeToV2();
        $taskRuns = new SqliteTaskRunRepository($pdo);
        $toctou = new ToctouCommitGuard($resolver, $guard, $nonces, $taskRuns, $auditWriter);
        return new ToolGateway($resolver, $pathValidator, $guard, $verifier, $authority, $cmdPolicy, $runner, $preWrite, $toctou, $auditWriter);
    }
}
