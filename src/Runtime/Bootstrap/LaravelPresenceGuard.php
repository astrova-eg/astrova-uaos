<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime\Bootstrap;

use UniversalAgentOS\Exceptions\LaravelIntegrationException;

/**
 * Fails closed when Laravel-only bridges are invoked outside a real Laravel installation.
 */
final class LaravelPresenceGuard
{
    public static function isLaravelAvailable(): bool
    {
        return class_exists(\Illuminate\Support\ServiceProvider::class, true)
            && class_exists(\Illuminate\Console\Command::class, true);
    }

    public static function assertAvailable(string $feature): void
    {
        if (!self::isLaravelAvailable()) {
            throw new LaravelIntegrationException(
                "Laravel framework is not installed or booted; cannot run Laravel integration '{$feature}' in standalone pure-PHP mode [" . LaravelIntegrationException::CODE_LARAVEL_ABSENT . '].'
            );
        }
    }
}
