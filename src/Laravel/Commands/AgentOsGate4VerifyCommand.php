<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel\Commands;

use UniversalAgentOS\Runtime\Cli\Handlers\Gate4VerifyCommandHandler;

/**
 * Thin Artisan wrapper delegating agent-os:gate4:verify to Gate4VerifyCommandHandler (REM-H-05).
 */
class AgentOsGate4VerifyCommand extends BaseArtisanCommand
{
    /** @var string */
    protected $signature = 'agent-os:gate4:verify {token} {--task=} {--operation=STAGE_ADVANCE} {--stage=10}';
    /** @var string */
    protected $description = 'Verify Gate 4 Ed25519 clearance token against task context';

    public function handle(): int
    {
        return $this->dispatchPureHandler(
            new Gate4VerifyCommandHandler(),
            'gate4:verify',
            ['token' => $this->safeArgument('token')],
            ['task' => $this->safeOption('task'), 'operation' => $this->safeOption('operation'), 'stage' => $this->safeOption('stage')]
        );
    }
}
