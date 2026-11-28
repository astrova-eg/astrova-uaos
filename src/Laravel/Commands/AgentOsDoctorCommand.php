<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel\Commands;

use UniversalAgentOS\Runtime\Cli\Handlers\DoctorCommandHandler;

/**
 * Thin Artisan wrapper delegating agent-os:doctor to DoctorCommandHandler (REM-H-05).
 */
class AgentOsDoctorCommand extends BaseArtisanCommand
{
    /** @var string */
    protected $signature = 'agent-os:doctor {--role=cli : Execution role (cli|runner|audit)} {--json : Emit machine-readable JSON diagnostics}';
    /** @var string */
    protected $description = 'Verify UAOS Windows x64 platform, SQLite/key integrity, ACLs, and Laravel dev-only isolation';

    public function handle(): int
    {
        return $this->dispatchPureHandler(new DoctorCommandHandler(), 'doctor', [], [
            'role' => $this->option('role'),
            'json' => $this->option('json'),
        ]);
    }
}
