<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Retrieval;

use UniversalAgentOS\Contracts\Retrieval\CurlRuntimeProbeInterface;
use UniversalAgentOS\Contracts\Retrieval\DnsResolverInterface;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\Exceptions\RetrievalSecurityException;

/**
 * Isolated SSRF-pinned streaming HTTP client with pure instance DI and zero static global state (REM-H-07 / REM-H-08).
 */
class SecureHttpClient
{
    private const MAX_REDIRECT_HOPS = 3;

    private readonly CurlRuntimeProbeInterface $curlProbe;
    private readonly SsrfIpPinningGuard $guard;
    private readonly HttpTransferExecutorInterface $executor;

    /** @param array<int, int> $allowedPorts */
    public function __construct(
        private readonly int $timeoutSeconds = 10,
        private readonly int $maxBytes = 5242880,
        private readonly bool $allowPrivate = false,
        private readonly array $allowedPorts = [80, 443],
        ?DnsResolverInterface $dnsResolver = null,
        ?HttpTransferExecutorInterface $transferExecutor = null,
        ?CurlRuntimeProbeInterface $curlProbe = null,
        private readonly int $maxHeaderBytes = 16384
    ) {
        $this->curlProbe = $curlProbe ?? new LiveCurlRuntimeProbe();
        if (!$this->curlProbe->isAvailable()) {
            throw new RetrievalSecurityException('ext-curl extension is required for SecureHttpClient.');
        }
        $this->guard = new SsrfIpPinningGuard($dnsResolver ?? new SystemDnsResolver());
        $this->executor = $transferExecutor ?? new HttpClientCurlExecutor($this->curlProbe);
    }

    public function isCurlAvailable(): bool { return $this->curlProbe->isAvailable(); }

    /** @param array<string, string> $headers @return array<string, mixed> */
    public function get(string $url, array $headers = [], ?callable $shouldAbort = null): array
    {
        return $this->request('GET', $url, $headers, null, $shouldAbort);
    }

    /** @param array<string, string> $headers @param callable():bool|null $shouldAbort @return array<string, mixed> */
    public function request(string $method, string $url, array $headers = [], ?string $body = null, ?callable $shouldAbort = null): array
    {
        $currentUrl = $url;
        $hops = 0;
        while ($hops <= self::MAX_REDIRECT_HOPS) {
            $pinnedIp = $this->assertValidEndpoint($currentUrl, $this->allowPrivate);
            $pinEntries = $this->buildPinEntries($currentUrl, $pinnedIp);
            $req = new HttpTransferRequest(
                method: $method,
                url: $currentUrl,
                headers: $headers,
                body: $body,
                pinnedResolveEntries: $pinEntries,
                connectTimeoutMs: min(5000, max(500, $this->timeoutSeconds * 1000)),
                requestTimeoutMs: max(1000, $this->timeoutSeconds * 1000),
                maxHeaderBytes: $this->maxHeaderBytes,
                maxBodyBytes: $this->maxBytes,
                maxRedirects: 0
            );
            $resp = $this->executor->execute($req, $shouldAbort);
            if (strlen($resp->body) > $this->maxBytes) {
                throw new RetrievalSecurityException("HTTP response size exceeded {$this->maxBytes} byte limit for '{$currentUrl}'.");
            }
            $respHeaders = array_change_key_case($resp->headers, CASE_LOWER);
            if ($resp->statusCode >= 300 && $resp->statusCode < 400 && isset($respHeaders['location'])) {
                if ($hops === self::MAX_REDIRECT_HOPS) {
                    throw new RetrievalSecurityException('HTTP redirect exceeded maximum hops (' . self::MAX_REDIRECT_HOPS . ") targeting '{$currentUrl}'");
                }
                $hops++;
                $nextUrl = $this->resolveRedirectUrl($currentUrl, (string)$respHeaders['location']);
                $this->guard->assertRedirectNotDowngraded($currentUrl, $nextUrl, RetrievalSecurityException::class);
                $currentUrl = $nextUrl;
                continue;
            }
            return [
                'status_code' => $resp->statusCode, 'headers' => $respHeaders, 'body' => $resp->body,
                'effective_url' => $currentUrl, 'pinned_ip' => $pinnedIp,
            ];
        }
        throw new RetrievalSecurityException("Maximum redirect limit reached for '{$url}'");
    }

    public function assertValidEndpoint(string $url, bool $allowPrivate): ?string
    {
        return $this->guard->assertValidEndpoint($url, $allowPrivate, $this->allowedPorts, RetrievalSecurityException::class);
    }

    public function isRestrictedIp(string $ip): bool { return $this->guard->isRestrictedIp($ip); }

    public function resolveRedirectUrl(string $baseUrl, string $location): string
    {
        return $this->guard->resolveRedirectUrl($baseUrl, $location, RetrievalSecurityException::class);
    }

    /** @return array<int, string> */
    private function buildPinEntries(string $url, ?string $pinnedIp): array
    {
        $host = trim((string)parse_url($url, PHP_URL_HOST), '[]');
        $scheme = strtolower((string)parse_url($url, PHP_URL_SCHEME));
        $port = parse_url($url, PHP_URL_PORT) ?? ($scheme === 'https' ? 443 : 80);
        if ($pinnedIp === null || $host === '' || filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return [];
        }
        return ["{$host}:{$port}:{$pinnedIp}"];
    }
}
