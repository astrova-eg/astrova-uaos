<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli\Handlers;

use Throwable;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;

/**
 * Pure-PHP Ed25519 Gate 4 clearance verification handler (REM-H-05).
 */
final class Gate4VerifyCommandHandler implements CliCommandHandlerInterface
{
    public function execute(CliInput $input, CliOutputWriter $output): int
    {
        try {
            $tokenJson = (string)($input->getArgument('token') ?? $input->getOption('token', ''));
            $taskId = (string)($input->getOption('task') ?: 'UNSPECIFIED-TASK');
            $operation = (string)($input->getOption('operation') ?: 'STAGE_ADVANCE');
            $stage = (int)($input->getOption('stage') ?: 10);

            $resolver = new PathResolver(projectRootDir: $input->projectRoot);
            $verifier = new Gate4Verifier(
                $resolver,
                new PersistentNonceStore($resolver),
                new PathValidator($resolver),
                new PinnedEd25519KeyProvider($resolver),
                new JsonlAuditLogWriter($resolver)
            );
            $request = new Gate4Request(basename($resolver->getProjectRootDir()), $resolver->getProjectRootDir(), $taskId, $stage, $stage, $operation);
            $response = $verifier->verifyToken($tokenJson, $request);
            $output->info("Gate 4 Status: {$response->decision} - {$response->reason}");
            return $response->cleared ? 0 : 1;
        } catch (Throwable $e) {
            $output->error('Gate 4 Verification Failed: ' . $e->getMessage());
            return 1;
        }
    }
}
