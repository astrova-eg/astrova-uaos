<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli\Handlers;

use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Pure-PHP profile review handler inspecting project-profile.json (REM-H-05).
 */
final class ProfileReviewCommandHandler implements CliCommandHandlerInterface
{
    public function __construct(private readonly ?PathResolver $pathResolver = null)
    {
    }

    public function execute(CliInput $input, CliOutputWriter $output): int
    {
        $resolver = $this->pathResolver ?? new PathResolver(projectRootDir: $input->projectRoot);
        $path = $resolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'project-profile.json';
        if (!is_file($path)) {
            $output->error("[WARN] No active profile found. Run 'agent-os profile:discover' first.");
            return 1;
        }
        $output->info((string)file_get_contents($path));
        return 0;
    }
}
