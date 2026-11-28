<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts;

/**
 * Framework-independent role-scoped runtime container abstraction (B-07).
 */
interface UaosRuntimeContainerInterface
{
    public function get(string $serviceId): object;

    public function has(string $serviceId): bool;

    public function getRole(): string;

    public function getProjectRoot(): string;

    public function shutdown(): void;
}
