<?php

declare(strict_types=1);

namespace UniversalAgentOS\Mcp;

use UniversalAgentOS\Contracts\Retrieval\CurlRuntimeProbeInterface;
use UniversalAgentOS\Contracts\Retrieval\DnsResolverInterface;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\Exceptions\McpException;
use UniversalAgentOS\Exceptions\RetrievalSecurityException;
use UniversalAgentOS\Research\Retrieval\HttpClientCurlExecutor;
use UniversalAgentOS\Research\Retrieval\LiveCurlRuntimeProbe;
use UniversalAgentOS\Research\Retrieval\SsrfIpPinningGuard;
use UniversalAgentOS\Research\Retrieval\SystemDnsResolver;

/**
 * Remote MCP Streamable HTTP Transport with pure DI, DNS pinning, and bounded streaming (REM-E-02 / REM-H-08).
 */
class StreamableHttpTransport implements McpTransportInterface
{
    private readonly CurlRuntimeProbeInterface $curlProbe;
    private readonly SsrfIpPinningGuard $guard;
    private readonly HttpTransferExecutorInterface $executor;
    private ?string $pinnedIp = null;
    private bool $open;

    /** @param array<string, string> $headers */
    public function __construct(
        private readonly string $endpointUrl,
        private readonly array $headers = [],
        private readonly int $timeoutSeconds = 15,
        private readonly bool $allowPrivate = false,
        ?DnsResolverInterface $dnsResolver = null,
        ?HttpTransferExecutorInterface $transferExecutor = null,
        ?CurlRuntimeProbeInterface $curlProbe = null,
        private readonly HttpTransportStreamReader $reader = new HttpTransportStreamReader()
    ) {
        $this->curlProbe = $curlProbe ?? new LiveCurlRuntimeProbe();
        if (!$this->curlProbe->isAvailable()) {
            throw new McpException('ext-curl is required for remote StreamableHttpTransport.');
        }
        $this->guard = new SsrfIpPinningGuard($dnsResolver ?? new SystemDnsResolver());
        $this->executor = $transferExecutor ?? new HttpClientCurlExecutor($this->curlProbe);
        $this->pinnedIp = $this->assertValidEndpoint($endpointUrl, $allowPrivate);
        $this->open = true;
    }

    public function isCurlAvailable(): bool { return $this->curlProbe->isAvailable(); }

    public function send(McpMessage $message): void
    {
        if (!$this->isOpen()) { throw new McpException('Cannot send message on closed HTTP transport.'); }
        $payload = $message->toJson();
        $targetUrl = $this->endpointUrl;
        $pinnedIp = $this->pinnedIp;
        $hops = 0;

        while ($hops < 3) {
            $host = trim((string)parse_url($targetUrl, PHP_URL_HOST), '[]');
            $scheme = strtolower((string)parse_url($targetUrl, PHP_URL_SCHEME));
            $port = parse_url($targetUrl, PHP_URL_PORT) ?? ($scheme === 'https' ? 443 : 80);
            $pin = ($pinnedIp !== null && $host !== '' && filter_var($host, FILTER_VALIDATE_IP) === false) ? ["{$host}:{$port}:{$pinnedIp}"] : [];
            $req = new HttpTransferRequest('POST', $targetUrl, array_merge($this->headers, ['Content-Type' => 'application/json', 'Accept' => 'application/json, text/event-stream']), $payload, $pin, min(5000, $this->timeoutSeconds * 1000), max(1000, $this->timeoutSeconds * 1000), 16384, HttpTransportStreamReader::MAX_RESPONSE_BYTES, 0);
            try { $resp = $this->executor->execute($req); } catch (RetrievalSecurityException $e) { throw new McpException($e->getMessage(), 0, $e); }

            $loc = $resp->headers['location'] ?? null;
            if ($resp->statusCode >= 300 && $resp->statusCode < 400 && is_string($loc)) {
                $hops++;
                $nextUrl = $this->resolveRedirectUrl($targetUrl, $loc);
                $this->guard->assertRedirectNotDowngraded($targetUrl, $nextUrl, McpException::class);
                $pinnedIp = $this->assertValidEndpoint($nextUrl, $this->allowPrivate);
                $targetUrl = $nextUrl;
                continue;
            }
            if ($resp->statusCode >= 400) { throw new McpException("Remote MCP server returned HTTP error {$resp->statusCode}: {$resp->body}"); }
            $this->reader->enqueueFromBody($resp->body, (string)($resp->headers['content-type'] ?? ''));
            return;
        }
        throw new McpException("HTTP transport exceeded maximum redirect hops (3) targeting '{$targetUrl}'");
    }

    public function receive(int $timeoutSeconds = 10): ?McpMessage { return $this->reader->dequeue(); }
    public function close(): void { $this->open = false; $this->reader->clear(); }
    public function isOpen(): bool { return $this->open; }

    /** @return array<string, mixed> */
    public function getDiagnostics(): array
    {
        return ['transport' => 'streamable_http', 'endpoint_url' => $this->endpointUrl, 'pinned_ip' => $this->pinnedIp, 'open' => $this->open, 'timeout_seconds' => $this->timeoutSeconds];
    }

    public function resolveRedirectUrl(string $baseUrl, string $location): string
    {
        return $this->guard->resolveRedirectUrl($baseUrl, $location, McpException::class);
    }

    public function assertValidEndpoint(string $url, bool $allowPrivate): ?string
    {
        return $this->guard->assertValidEndpoint($url, $allowPrivate, null, McpException::class);
    }

    public function isRestrictedIp(string $ip): bool { return $this->guard->isRestrictedIp($ip); }
}
