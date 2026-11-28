<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel\Commands;

use UniversalAgentOS\Runtime\Cli\Handlers\ProfileDiscoverCommandHandler;

/**
 * Thin Artisan wrapper delegating agent-os:profile:discover to ProfileDiscoverCommandHandler (REM-H-05).
 */
class AgentOsProfileDiscoverCommand extends BaseArtisanCommand
{
    /** @var string */
    protected $signature = 'agent-os:profile:discover';
    /** @var string */
    protected $description = 'Discover host project technology stack and write project-profile.json';

    public function handle(): int
    {
        return $this->dispatchPureHandler(new ProfileDiscoverCommandHandler(), 'profile:discover');
    }
}
