<?php

declare(strict_types=1);

namespace UniversalAgentOS\Laravel;

/**
 * Registers UAOS Artisan dev commands exclusively in non-production console contexts (REM-G-01).
 */
final class DevConsoleRegistrar
{
    /** @var array<int, class-string> */
    private const DEV_COMMANDS = [
        Commands\AgentOsInitCommand::class,
        Commands\AgentOsProfileDiscoverCommand::class,
        Commands\AgentOsRunCommand::class,
        Commands\AgentOsGate4VerifyCommand::class,
        Commands\AgentOsDoctorCommand::class,
        Commands\AgentOsAuditVerifyCommand::class,
        Commands\AgentOsResearchReindexCommand::class,
    ];

    public function shouldActivate(?object $app): bool
    {
        if (filter_var((string)(getenv('UAOS_DISABLE_LARAVEL_PROVIDER') ?: 'false'), FILTER_VALIDATE_BOOLEAN)) {
            return false;
        }
        if ($app === null) {
            return false;
        }
        if (method_exists($app, 'isProduction') && $app->isProduction()) {
            return false;
        }
        if (method_exists($app, 'environment') && $app->environment('production')) {
            return false;
        }
        if (method_exists($app, 'runningInConsole') && !$app->runningInConsole()) {
            return false;
        }
        return true;
    }

    public function registerCommands(object $provider, ?object $app): void
    {
        if (!$this->shouldActivate($app)) {
            return;
        }
        if (method_exists($app, 'runningInConsole') && $app->runningInConsole() && method_exists($provider, 'commands')) {
            $provider->commands(self::DEV_COMMANDS);
        }
    }
}
