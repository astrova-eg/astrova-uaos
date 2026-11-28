<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Retrieval;

use UniversalAgentOS\Contracts\Retrieval\DnsResolverInterface;

/**
 * Live system DNS resolver querying A and AAAA records cleanly without static global hooks (REM-H-08).
 */
final class SystemDnsResolver implements DnsResolverInterface
{
    /** @return array<int, string> */
    public function resolve(string $host): array
    {
        $records = @dns_get_record($host, DNS_A | DNS_AAAA);
        $ips = [];
        if (is_array($records)) {
            foreach ($records as $r) {
                $ip = $r['ip'] ?? $r['ipv6'] ?? null;
                if (is_string($ip) && $ip !== '') {
                    $ips[] = $ip;
                }
            }
        }
        if ($ips === []) {
            $v4 = @gethostbynamel($host);
            if (is_array($v4)) {
                $ips = $v4;
            }
        }
        return array_values(array_unique($ips));
    }
}
