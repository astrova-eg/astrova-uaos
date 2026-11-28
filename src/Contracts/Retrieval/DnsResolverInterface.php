<?php

declare(strict_types=1);

namespace UniversalAgentOS\Contracts\Retrieval;

/**
 * DNS resolution abstraction allowing isolated SSRF validation without static hooks (REM-H-08).
 */
interface DnsResolverInterface
{
    /**
     * Resolves A / AAAA IP addresses for the given hostname.
     *
     * @return array<int, string>
     */
    public function resolve(string $host): array;
}
