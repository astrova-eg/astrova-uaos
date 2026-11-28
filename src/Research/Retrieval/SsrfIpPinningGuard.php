<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Retrieval;

use UniversalAgentOS\Contracts\Retrieval\DnsResolverInterface;

/**
 * Shared SSRF validation, CIDR blocking, DNS pinning, and redirect safety guard backed by DnsResolverInterface (REM-E-02 / REM-H-08).
 */
final class SsrfIpPinningGuard
{
    private const BLOCKED_PORTS = [22, 23, 25, 110, 143, 445, 3306, 5432, 6379, 9200, 11211, 27017];
    private const RESTRICTED_IPV4 = [
        '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
        '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24',
        '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24',
        '224.0.0.0/4', '240.0.0.0/4',
    ];

    public function __construct(private readonly DnsResolverInterface $dnsResolver = new SystemDnsResolver())
    {
    }

    /** @param array<int, int>|null $allowedPorts @param class-string<\Throwable> $exClass */
    public function assertValidEndpoint(string $url, bool $allowPrivate, ?array $allowedPorts, string $exClass): ?string
    {
        if (filter_var($url, FILTER_VALIDATE_URL) === false) { throw new $exClass("Invalid endpoint URL: '{$url}'"); }
        $parts = parse_url($url);
        if ($parts === false || !isset($parts['scheme'], $parts['host'])) { throw new $exClass("Malformed URL: '{$url}'"); }
        $scheme = strtolower($parts['scheme']);
        if (!in_array($scheme, ['http', 'https'], true)) { throw new $exClass("Unsupported URL scheme '{$scheme}'. Only http and https permitted."); }
        if (isset($parts['user']) || isset($parts['pass'])) { throw new $exClass("SSRF blocked: Embedded credentials in URL prohibited: '{$url}'"); }
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);
        if (in_array($port, self::BLOCKED_PORTS, true) || ($allowedPorts !== null && !$allowPrivate && !in_array($port, $allowedPorts, true))) {
            throw new $exClass("SSRF blocked: Prohibited service port {$port} targeting '{$url}'");
        }
        $host = trim($parts['host']);
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) { $host = substr($host, 1, -1); }
        if ($allowPrivate) { return filter_var($host, FILTER_VALIDATE_IP) !== false ? $host : null; }
        return $this->assertNotRestrictedHost($host, $exClass);
    }

    /** @param class-string<\Throwable> $exClass */
    private function assertNotRestrictedHost(string $host, string $exClass): string
    {
        $lower = strtolower($host);
        if ($lower === '' || $lower === 'localhost' || str_ends_with($lower, '.localhost')
            || ctype_digit($host) || preg_match('/^(0[0-9]|0x[0-9a-f])/i', $host) || str_contains($host, '%')) {
            throw new $exClass("SSRF blocked: Restricted or ambiguous host identifier '{$host}'.");
        }
        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            if ($this->isRestrictedIp($host)) { throw new $exClass("SSRF blocked: Direct access to private/restricted IP '{$host}' prohibited."); }
            return $host;
        }
        $ips = [];
        foreach ($this->dnsResolver->resolve($host) as $entry) {
            $ip = is_array($entry) ? ($entry['ip'] ?? $entry['ipv6'] ?? null) : $entry;
            if (!is_string($ip) || $this->isRestrictedIp($ip)) {
                throw new $exClass("SSRF blocked: Host '{$host}' resolved to restricted IP '" . (is_scalar($ip) ? (string)$ip : 'invalid') . "'.");
            }
            $ips[] = $ip;
        }
        if ($ips === []) { throw new $exClass("SSRF blocked: Host '{$host}' failed DNS resolution."); }
        return $ips[0];
    }

    public function isRestrictedIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $long = ip2long($ip);
            if ($long === false) { return true; }
            foreach (self::RESTRICTED_IPV4 as $cidr) {
                [$sub, $bits] = explode('/', $cidr);
                $mask = -1 << (32 - (int)$bits);
                if (($long & $mask) === ((int)ip2long($sub) & $mask)) { return true; }
            }
            return false;
        }
        $bin = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false ? @inet_pton($ip) : false;
        if (!is_string($bin) || strlen($bin) !== 16) { return true; }
        if ($bin === str_repeat("\0", 16) || $bin === str_repeat("\0", 15) . "\1") { return true; }
        if (substr($bin, 0, 12) === str_repeat("\0", 10) . "\xff\xff" || substr($bin, 0, 12) === str_repeat("\0", 12)) {
            $mapped = @inet_ntop(substr($bin, 12, 4));
            return $mapped === false || $this->isRestrictedIp($mapped);
        }
        $b0 = ord($bin[0]); $b1 = ord($bin[1]);
        if (($b0 === 0xfe && ($b1 & 0xc0) === 0x80) || ($b0 & 0xfe) === 0xfc || $b0 === 0xff) { return true; }
        return substr($bin, 0, 4) === "\x20\x01\x0d\xb8";
    }

    /** @param class-string<\Throwable> $exClass */
    public function resolveRedirectUrl(string $baseUrl, string $location, string $exClass): string
    {
        $loc = trim($location);
        if ($loc === '' || preg_match('/[\r\n\0]/', $loc) === 1) { throw new $exClass('Invalid HTTP redirect Location header.'); }
        $base = parse_url($baseUrl);
        if ($base === false || !isset($base['scheme'], $base['host'])) { throw new $exClass("Invalid redirect base URL '{$baseUrl}'."); }
        if (preg_match('/^https?:\/\//i', $loc) === 1) { return $loc; }
        if (str_starts_with($loc, '//')) { return strtolower($base['scheme']) . ':' . $loc; }
        $authority = $base['host'] . (isset($base['port']) ? ':' . $base['port'] : '');
        $path = str_starts_with($loc, '/') ? $loc : '/' . ltrim($loc, '/');
        return strtolower($base['scheme']) . '://' . $authority . $path;
    }

    /** @param class-string<\Throwable> $exClass */
    public function assertRedirectNotDowngraded(string $fromUrl, string $toUrl, string $exClass): void
    {
        if (str_starts_with(strtolower($fromUrl), 'https://') && str_starts_with(strtolower($toUrl), 'http://')) {
            throw new $exClass('HTTP downgrade redirect (https -> http) blocked.');
        }
    }
}
