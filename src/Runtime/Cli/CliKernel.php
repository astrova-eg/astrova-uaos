<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Cli;

use Throwable;
use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\Cli\CliCommandHandlerInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\ToolGatewayInterface;
use UniversalAgentOS\Mcp\McpServer;
use UniversalAgentOS\Runtime\Bootstrap\UaosRuntimeFactory;
use UniversalAgentOS\Runtime\Cli\Handlers\AuditVerifyCommandHandler;
use UniversalAgentOS\Runtime\Cli\Handlers\DoctorCommandHandler;
use UniversalAgentOS\Runtime\Cli\Handlers\Gate4VerifyCommandHandler;
use UniversalAgentOS\Runtime\Cli\Handlers\InitCommandHandler;
use UniversalAgentOS\Runtime\Cli\Handlers\ProfileDiscoverCommandHandler;
use UniversalAgentOS\Runtime\Cli\Handlers\ProfileReviewCommandHandler;
use UniversalAgentOS\Runtime\Cli\Handlers\ResearchReindexCommandHandler;
use UniversalAgentOS\Runtime\Cli\Handlers\RunCommandHandler;

/**
 * Pure-PHP CLI dispatcher serving bin/agent-os without Illuminate/Artisan dependencies (REM-H-05).
 */
final class CliKernel
{
    public const VERSION = '2.0.0';

    /** @var array<string, CliCommandHandlerInterface> */
    private array $handlers = [];

    public function __construct(?UaosRuntimeFactory $factory = null)
    {
        $this->handlers = [
            'init' => new InitCommandHandler(),
            'profile:discover' => new ProfileDiscoverCommandHandler(),
            'profile:review' => new ProfileReviewCommandHandler(),
            'research:reindex' => new ResearchReindexCommandHandler(),
            'audit:verify' => new AuditVerifyCommandHandler(),
            'gate4:verify' => new Gate4VerifyCommandHandler(),
            'doctor' => new DoctorCommandHandler(),
            'run' => new RunCommandHandler(),
        ];
        $this->factory = $factory ?? new UaosRuntimeFactory();
    }

    private readonly UaosRuntimeFactory $factory;

    /** @param array<int, string> $argv */
    public function run(array $argv, ?CliOutputWriter $writer = null): int
    {
        $out = $writer ?? new CliOutputWriter(true);
        $args = array_slice($argv, 1);
        $command = $args[0] ?? '--help';

        if ($command === '--version' || $command === '-v') {
            $out->info('Universal Agent Operating System (UAOS) v' . self::VERSION);
            return 0;
        }
        if ($command === 'mcp:serve') {
            $c = null;
            try {
                $mcpInput = $this->parseInput('mcp:serve', array_slice($args, 1));
                $c = $this->factory->createContainer('cli', $mcpInput->projectRoot ?: (string)getcwd());
                (new McpServer($c->get(PathResolverInterface::class), $c->get(ToolGatewayInterface::class), $c->get(AuthorityPolicyInterface::class), $c->get(AuditLogWriterInterface::class)))->listenStdio();
                return 0;
            } catch (Throwable $e) {
                $out->error('[ERROR] ' . $e->getMessage());
                return 1;
            } finally {
                $c?->shutdown();
            }
        }
        if (!isset($this->handlers[$command])) {
            $out->info($this->helpText());
            return 0;
        }
        try {
            return $this->handlers[$command]->execute($this->parseInput($command, array_slice($args, 1)), $out);
        } catch (Throwable $e) {
            $out->error('[ERROR] ' . $e->getMessage());
            return 1;
        }
    }

    /** @param array<int, string> $rest */
    public function parseInput(string $command, array $rest): CliInput
    {
        [$opts, $pos] = [[], []];
        foreach ($rest as $arg) {
            if (str_starts_with($arg, '--')) {
                $parts = explode('=', substr($arg, 2), 2);
                $opts[$parts[0]] = $parts[1] ?? true;
            } else {
                $pos[] = $arg;
            }
        }
        $namedArgs = [];
        if ($command === 'audit:verify' && isset($pos[0])) { $namedArgs['runId'] = $pos[0]; }
        if ($command === 'gate4:verify' && isset($pos[0])) { $namedArgs['token'] = $pos[0]; }
        $envRoot = getenv('AGENT_OS_PROJECT_ROOT');
        $root = isset($opts['root']) && is_string($opts['root'])
            ? $opts['root']
            : ((is_string($envRoot) && $envRoot !== '') ? $envRoot : (string)getcwd());
        return new CliInput($command, $namedArgs, $opts, $root);
    }

    private function helpText(): string
    {
        return "Universal Agent Operating System (UAOS) CLI v" . self::VERSION . "\nAvailable commands:\n"
            . "  init              Initialize .agent-os/ workspace in host project\n"
            . "  profile:discover  Automatically inspect project and generate profile\n"
            . "  profile:review    Review discovered project technology profile\n"
            . "  research:reindex  Verify sealed dossiers and rebuild uaos.sqlite index\n"
            . "  audit:verify      Verify JSONL audit hash chain and anchor receipts\n"
            . "  gate4:verify      Verify Ed25519 Gate 4 cryptographic token\n"
            . "  doctor            Run security, platform, storage & isolation preflight (--json)\n"
            . "  run               Execute task through Section 11 Orchestrator\n"
            . "  mcp:serve         Launch Model Context Protocol stdio server\n"
            . "  --version         Display package version";
    }
}
