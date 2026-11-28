<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

use UniversalAgentOS\Contracts\Retrieval\CurlRuntimeProbeInterface;
use UniversalAgentOS\Contracts\Retrieval\DnsResolverInterface;
use UniversalAgentOS\Contracts\Retrieval\HttpTransferExecutorInterface;
use UniversalAgentOS\DTO\HttpTransferRequest;
use UniversalAgentOS\DTO\HttpTransferResponse;
use UniversalAgentOS\Exceptions\RetrievalSecurityException;
use UniversalAgentOS\Research\Retrieval\SecureHttpClient;
use UniversalAgentOS\Tests\Assert;

class RetrievalSsrfAndSecurityTest
{
    public static function run(): void
    {
        $dns = new class implements DnsResolverInterface {
            public function resolve(string $host): array
            {
                return match ($host) {
                    'rebind-attack.internal.test' => ['127.0.0.1'],
                    'example.com' => ['93.184.216.34'],
                    default => [],
                };
            }
        };
        $client = new SecureHttpClient(timeoutSeconds: 5, maxBytes: 1024, allowPrivate: false, dnsResolver: $dns);

        $blockedUrls = [
            'IPv4 loopback 127.0.0.1 blocked fail-closed' => 'http://127.0.0.1/doc',
            'IPv4 RFC1918 10.0.0.1 blocked fail-closed' => 'http://10.0.0.1/doc',
            'IPv4 RFC1918 192.168.1.1 blocked fail-closed' => 'http://192.168.1.1/doc',
            'IPv4 RFC1918 172.16.0.1 blocked fail-closed' => 'http://172.16.0.1/doc',
            'Link-local cloud metadata IP blocked fail-closed' => 'http://169.254.169.254/latest/meta-data/',
            'IPv6 loopback [::1] blocked fail-closed' => 'http://[::1]/doc',
            'IPv6 unspecified [::] blocked fail-closed' => 'http://[::]/doc',
            'IPv6 link-local [fe80::1] blocked fail-closed' => 'http://[fe80::1]/doc',
            'IPv6 unique-local [fc00::1] blocked fail-closed' => 'http://[fc00::1]/doc',
            'IPv4-mapped IPv6 loopback blocked fail-closed' => 'http://[::ffff:127.0.0.1]/doc',
            'IPv4-mapped IPv6 cloud metadata blocked fail-closed' => 'http://[::ffff:169.254.169.254]/doc',
            'localhost hostname blocked fail-closed' => 'http://localhost/doc',
            'Dword integer IP notation blocked fail-closed' => 'http://2130706433/doc',
            'Octal IP notation blocked fail-closed' => 'http://0177.0.0.1/doc',
            'Embedded URL credentials blocked fail-closed' => 'http://admin:secret@example.com/doc',
            'SSH port 22 blocked fail-closed' => 'http://93.184.216.34:22/doc',
            'Redis port 6379 blocked fail-closed' => 'http://93.184.216.34:6379/doc',
            'Non-standard port 8080 without allowlist blocked fail-closed' => 'http://93.184.216.34:8080/doc',
            'DNS resolving to loopback IP blocked fail-closed' => 'http://rebind-attack.internal.test/doc',
        ];
        foreach ($blockedUrls as $msg => $u) {
            Assert::assertThrows(RetrievalSecurityException::class, static fn () => $client->get($u), $msg);
        }

        $mockClient = static fn (callable $fn): SecureHttpClient => new SecureHttpClient(
            timeoutSeconds: 5,
            maxBytes: 1024,
            allowPrivate: false,
            dnsResolver: $dns,
            transferExecutor: new class($fn) implements HttpTransferExecutorInterface {
                /** @var \Closure */
                private readonly \Closure $fn;
                public function __construct(callable $fn) { $this->fn = $fn(...); }
                public function execute(HttpTransferRequest $req, ?callable $shouldAbort = null): HttpTransferResponse
                {
                    $r = ($this->fn)($req->method, $req->url, $req->headers);
                    return new HttpTransferResponse((int)$r['status_code'], (array)$r['headers'], (string)$r['body']);
                }
            }
        );

        $redirMeta = $mockClient(static fn ($m, $u) => $u === 'https://example.com/start'
            ? ['status_code' => 302, 'headers' => ['location' => 'http://169.254.169.254/latest/meta-data/'], 'body' => '']
            : ['status_code' => 200, 'headers' => [], 'body' => 'OK']);
        Assert::assertThrows(RetrievalSecurityException::class, static fn () => $redirMeta->get('https://example.com/start'), 'Redirect to link-local metadata blocked');

        $infRedir = $mockClient(static fn () => ['status_code' => 302, 'headers' => ['location' => 'https://example.com/infinite-redirect'], 'body' => '']);
        Assert::assertThrows(RetrievalSecurityException::class, static fn () => $infRedir->get('https://example.com/infinite-redirect'), 'Redirect exceeding maximum hops blocked');

        $oversize = $mockClient(static fn () => ['status_code' => 200, 'headers' => ['content-type' => 'text/plain'], 'body' => str_repeat('A', 2048)]);
        Assert::assertThrows(RetrievalSecurityException::class, static fn () => $oversize->get('https://example.com/oversized'), 'Response exceeding maxBytes ceiling blocked');

        $noCurl = new class implements CurlRuntimeProbeInterface {
            public function isAvailable(): bool { return false; }
        };
        Assert::assertThrows(RetrievalSecurityException::class, static fn () => new SecureHttpClient(curlProbe: $noCurl), 'SecureHttpClient fails closed when ext-curl is unavailable');
    }
}
