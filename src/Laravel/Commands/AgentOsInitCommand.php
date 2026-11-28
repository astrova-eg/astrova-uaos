<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel\Commands;

use UniversalAgentOS\Runtime\Cli\Handlers\InitCommandHandler;

/**
 * Thin Artisan wrapper delegating agent-os:init to InitCommandHandler (REM-H-05).
 */
class AgentOsInitCommand extends BaseArtisanCommand
{
    /** @var string */
    protected $signature = 'agent-os:init';
    /** @var string */
    protected $description = 'Initialize .agent-os/ workspace directory structure';

    public function handle(): int
    {
        return $this->dispatchPureHandler(new InitCommandHandler(), 'init');
    }
}
