<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel\Commands;

use UniversalAgentOS\Runtime\Cli\Handlers\ResearchReindexCommandHandler;

/**
 * Thin Artisan wrapper delegating agent-os:research:reindex to ResearchReindexCommandHandler (REM-H-05).
 */
class AgentOsResearchReindexCommand extends BaseArtisanCommand
{
    /** @var string */
    protected $signature = 'agent-os:research:reindex {--run=RESEARCH-REINDEX}';
    /** @var string */
    protected $description = 'Verify sealed Research Dossier digests and rebuild uaos.sqlite index';

    public function handle(): int
    {
        return $this->dispatchPureHandler(new ResearchReindexCommandHandler(), 'research:reindex', [], [
            'run' => $this->option('run'),
        ]);
    }
}
