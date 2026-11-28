<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli\Handlers;

use Throwable;
use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Research\Repository\ResearchReindexService;
use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;
use UniversalAgentOS\Runtime\PathResolver;

/**
 * Pure-PHP sealed dossier reindex handler shared across CLI and Artisan (REM-H-05).
 */
final class ResearchReindexCommandHandler implements CliCommandHandlerInterface
{
    public function __construct(private readonly ?PathResolver $pathResolver = null)
    {
    }

    public function execute(CliInput $input, CliOutputWriter $output): int
    {
        try {
            $resolver = $this->pathResolver ?? new PathResolver(projectRootDir: $input->projectRoot);
            $runId = (string)($input->getOption('run') ?: 'RESEARCH-REINDEX');
            $res = (new ResearchReindexService($resolver))->reindexSealedDossiers($runId);
            $output->info("Reindexed {$res['indexed']} sealed dossiers into uaos.sqlite v{$res['schema_version']}.");
            return 0;
        } catch (Throwable $e) {
            $output->error('Research reindex failed: ' . $e->getMessage());
            return 1;
        }
    }
}
