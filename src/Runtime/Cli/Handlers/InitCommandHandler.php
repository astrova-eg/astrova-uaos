<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli\Handlers;

use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\ProjectStorageManager;

/**
 * Pure-PHP workspace initialization handler for both bin/agent-os and Artisan (REM-H-05).
 */
final class InitCommandHandler implements CliCommandHandlerInterface
{
    public function __construct(private readonly ?PathResolver $pathResolver = null)
    {
    }

    public function execute(CliInput $input, CliOutputWriter $output): int
    {
        $resolver = $this->pathResolver ?? new PathResolver(projectRootDir: $input->projectRoot);
        (new ProjectStorageManager($resolver))->initializeStorage();
        $output->info('[OK] Initialized UAOS workspace at: ' . $resolver->getProjectStorageDir());
        return 0;
    }
}
