<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli\Handlers;

use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Discovery\ProjectDiscoveryEngine;
use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Pure-PHP project stack discovery handler shared across CLI and Artisan (REM-H-05).
 */
final class ProfileDiscoverCommandHandler implements CliCommandHandlerInterface
{
    public function __construct(private readonly ?PathResolver $pathResolver = null)
    {
    }

    public function execute(CliInput $input, CliOutputWriter $output): int
    {
        $resolver = $this->pathResolver ?? new PathResolver(projectRootDir: $input->projectRoot);
        $profile = (new ProjectDiscoveryEngine($resolver))->generateProfile($resolver->getProjectRootDir());
        $output->info('[OK] Project profile updated for: ' . ($profile['project_name'] ?? ''));
        $output->info('     Backend: ' . ($profile['technologies']['backend_framework'] ?? 'unknown'));
        $output->info('     Database: ' . ($profile['technologies']['database_engine'] ?? 'unknown'));
        $output->info('     Frontend: ' . ($profile['technologies']['frontend_framework'] ?? 'unknown'));
        return 0;
    }
}
