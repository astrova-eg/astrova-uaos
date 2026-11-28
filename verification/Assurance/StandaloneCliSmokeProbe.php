<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification\Assurance;

use UniversalAgentOS\Runtime\Cli\CliKernel;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;

/**
 * Standalone non-Laravel CLI smoke probe verifying zero Illuminate\* classes load in memory (REM-H-06).
 */
final class StandaloneCliSmokeProbe
{
    /** @return array{exit_code: int, declared_illuminate: array<int, string>, output: string} */
    public static function probeVersionAndInit(string $tempRoot): array
    {
        $prev = getenv('AGENT_OS_PROJECT_ROOT');
        putenv('AGENT_OS_PROJECT_ROOT=' . $tempRoot);
        try {
            $kernel = new CliKernel();
            $w1 = new CliOutputWriter(false);
            $c1 = $kernel->run(['agent-os', '--version'], $w1);
            $w2 = new CliOutputWriter(false);
            $c2 = $kernel->run(['agent-os', 'init'], $w2);
            $illuminate = array_values(array_filter(get_declared_classes(), static fn (string $c): bool => str_starts_with($c, 'Illuminate\\')));
            return [
                'exit_code' => max($c1, $c2),
                'declared_illuminate' => $illuminate,
                'output' => implode("\n", array_merge($w1->getStdoutLines(), $w2->getStdoutLines())),
            ];
        } finally {
            putenv($prev === false ? 'AGENT_OS_PROJECT_ROOT' : 'AGENT_OS_PROJECT_ROOT=' . $prev);
        }
    }
}
