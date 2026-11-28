<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel\Commands;

use UniversalAgentOS\Runtime\Cli\Handlers\RunCommandHandler;

/**
 * Thin Artisan wrapper delegating agent-os:run to pure-PHP RunCommandHandler (REM-H-05).
 */
class AgentOsRunCommand extends BaseArtisanCommand
{
    /** @var string */
    protected $signature = 'agent-os:run {--task=} {--prompt=} {--agent=} {--stage=1}';
    /** @var string */
    protected $description = 'Dispatch an autonomous agent task';

    public function handle(): int
    {
        return $this->dispatchPureHandler(new RunCommandHandler(), 'run', [], [
            'task' => $this->option('task'),
            'prompt' => $this->option('prompt'),
            'agent' => $this->option('agent'),
            'stage' => $this->option('stage'),
        ]);
    }
}
