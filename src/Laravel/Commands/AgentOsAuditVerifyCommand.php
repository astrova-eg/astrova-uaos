<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel\Commands;

use UniversalAgentOS\Runtime\Cli\Handlers\AuditVerifyCommandHandler;

/**
 * Thin Artisan wrapper delegating agent-os:audit:verify to AuditVerifyCommandHandler (REM-H-05).
 */
class AgentOsAuditVerifyCommand extends BaseArtisanCommand
{
    /** @var string */
    protected $signature = 'agent-os:audit:verify {runId} {--anchor-receipt=} {--root=}';
    /** @var string */
    protected $description = 'Verify local hash-chained JSONL run audit logs against anchored Ed25519 checkpoints';

    public function handle(): int
    {
        return $this->dispatchPureHandler(
            new AuditVerifyCommandHandler(),
            'audit:verify',
            ['runId' => $this->safeArgument('runId')],
            ['anchor-receipt' => $this->safeOption('anchor-receipt'), 'root' => $this->safeOption('root')]
        );
    }
}
