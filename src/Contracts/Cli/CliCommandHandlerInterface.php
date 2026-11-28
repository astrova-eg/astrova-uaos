<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Cli;

use UniversalAgentOS\Runtime\Cli\CliInput;
use UniversalAgentOS\Runtime\Cli\CliOutputWriter;

/**
 * Framework-independent pure-PHP CLI command handler contract (REM-H-05).
 */
interface CliCommandHandlerInterface
{
    public function execute(CliInput $input, CliOutputWriter $output): int;
}
