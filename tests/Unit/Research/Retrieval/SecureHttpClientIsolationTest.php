<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Research\Retrieval;

use UniversalAgentOS\Contracts\Retrieval\CurlRuntimeProbeInterface;
use UniversalAgentOS\Contracts\Retrieval\DnsResolverInterface;
use UniversalAgentOS\Mcp\StreamableHttpTransport;
use UniversalAgentOS\Research\Retrieval\HttpClientCurlExecutor;
use UniversalAgentOS\Research\Retrieval\SecureHttpClient;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies REM-H-08 & REM-H-07 static scan invariants: 0 global test hooks and 0 BUFFERING CURL opts.
 */
final class SecureHttpClientIsolationTest
{
    public static function run(): void
    {
        foreach ([SecureHttpClient::class, StreamableHttpTransport::class] as $cls) {
            $rc = new \ReflectionClass($cls);
            Assert::assertCount(0, $rc->getStaticProperties(), "{$cls} has 0 static properties");
            $setters = array_filter($rc->getMethods(), static fn (\ReflectionMethod $m): bool => str_ends_with($m->getName(), 'ForTesting'));
            Assert::assertCount(0, $setters, "{$cls} has 0 *ForTesting static hooks");
        }

        // Cross-instance DI isolation: client A mocks private DNS, client B keeps clean public resolver
        $mockPrivateDns = new class implements DnsResolverInterface {
            public function resolve(string $host): array { return ['127.0.0.1']; }
        };
        $mockPublicDns = new class implements DnsResolverInterface {
            public function resolve(string $host): array { return ['93.184.216.34']; }
        };
        $clientA = new SecureHttpClient(dnsResolver: $mockPrivateDns);
        $clientB = new SecureHttpClient(dnsResolver: $mockPublicDns);

        $threwA = false;
        try { $clientA->assertValidEndpoint('https://isolated.example.test/x', false); } catch (\Throwable) { $threwA = true; }
        Assert::assertTrue($threwA, 'Client A blocked restricted DNS isolate');
        Assert::assertEquals('93.184.216.34', $clientB->assertValidEndpoint('https://isolated.example.test/x', false), 'Client B remains isolated from Client A mock');

        // Disabled probe only breaks that single instance
        $noCurl = new class implements CurlRuntimeProbeInterface {
            public function isAvailable(): bool { return false; }
        };
        $threwCurl = false;
        try { new SecureHttpClient(curlProbe: $noCurl); } catch (\Throwable) { $threwCurl = true; }
        Assert::assertTrue($threwCurl, 'No-curl DI probe fails closed on that instance');
        Assert::assertTrue((new SecureHttpClient())->isCurlAvailable(), 'Default SecureHttpClient unaffected by isolated probe');

        // REM-H-07: Verify zero CURLOPT_RETURNTRANSFER / CURLOPT_HEADER => true in executor
        $execSrc = (string)file_get_contents((new \ReflectionClass(HttpClientCurlExecutor::class))->getFileName());
        Assert::assertFalse(str_contains($execSrc, 'CURLOPT_RETURNTRANSFER'), 'HttpClientCurlExecutor uses streaming WRITEFUNCTION instead of CURLOPT_RETURNTRANSFER');
        Assert::assertFalse(str_contains($execSrc, 'CURLOPT_HEADER =>'), 'HttpClientCurlExecutor uses streaming HEADERFUNCTION instead of CURLOPT_HEADER');
    }
}
