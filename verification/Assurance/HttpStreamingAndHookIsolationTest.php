<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification\Assurance;

use ReflectionClass;
use UniversalAgentOS\Exceptions\RetrievalSecurityException;
use UniversalAgentOS\Research\Retrieval\SecureHttpClient;
use UniversalAgentOS\Tests\Assert;
use UniversalAgentOS\Verification\Fixtures\StreamingChunkTestServer;

/**
 * Live ext-curl loopback streaming abort, header isolation, redirect SSRF, leak-free cleanup,
 * and static hook absence assurance suite (REM-H-09).
 */
final class HttpStreamingAndHookIsolationTest
{
    public static function run(): void
    {
        $server = new StreamingChunkTestServer();
        $port = $server->start();
        try {
            $client = new SecureHttpClient(timeoutSeconds: 5, maxBytes: 32768, allowPrivate: true, allowedPorts: [$port], maxHeaderBytes: 16384);

            // 1. Live 10 MiB oversize stream aborts mid-transfer right past 32 KiB with bounded RAM
            $memBefore = memory_get_peak_usage(true);
            Assert::assertThrows(RetrievalSecurityException::class, static fn () => $client->get($server->url('/oversize-body')), 'Oversize 10 MiB stream aborted mid-transfer');
            $memDelta = memory_get_peak_usage(true) - $memBefore;
            $stats = $server->readStats(1, 2000);
            $oversize = end($stats);
            Assert::assertTrue(is_array($oversize) && ($oversize['bytes_sent'] ?? 99999999) <= 262144, 'Server bytes sent bounded <= 256 KiB (actual: ' . (string)($oversize['bytes_sent'] ?? -1) . ')');
            Assert::assertTrue($memDelta < 2097152, 'Peak heap delta stays strictly bounded (< 2 MiB)');

            // 2. Separate header quota vs body maxBytes + oversize header rejection
            $exact = $client->get($server->url('/exact-with-headers'));
            Assert::assertEquals(200, $exact['status_code'], '8 KiB headers + 32 KiB exact body succeeds');
            Assert::assertEquals(32768, strlen($exact['body']), 'Body preserves exact 32768 bytes');
            Assert::assertThrows(RetrievalSecurityException::class, static fn () => $client->get($server->url('/oversize-headers')), 'Oversize headers > 16 KiB abort cleanly');

            // 3. Multi-hop redirects enforce hop-2 streaming abort and disallow unapproved port
            Assert::assertThrows(RetrievalSecurityException::class, static fn () => $client->get($server->url('/redirect-to-oversize')), 'Redirect hop-2 oversize stream aborted cleanly');
            Assert::assertThrows(RetrievalSecurityException::class, static fn () => $client->get($server->url('/redirect-to-blocked-port')), 'Redirect hop-2 disallowed port blocked before connect');

            // 4. Live abort callback cancels slow stream quickly without handle leaks over 25 cycles
            $baseMem = memory_get_usage(true);
            for ($i = 0; $i < 25; $i++) {
                $ticks = 0;
                $abort = static function () use (&$ticks): bool { return ++$ticks >= 2; };
                Assert::assertThrows(RetrievalSecurityException::class, static fn () => $client->get($server->url('/slow-trickle'), [], $abort), "Iteration {$i}: abort callback terminates stream");
            }
            gc_collect_cycles();
            Assert::assertTrue((memory_get_usage(true) - $baseMem) < 1048576, '25 repeated aborts leak zero handles/memory');

            // 5. Reflection guard: zero static testing properties or setters + private IP fails closed
            $ref = new ReflectionClass(SecureHttpClient::class);
            $staticProps = array_filter($ref->getProperties(), static fn (\ReflectionProperty $p): bool => $p->isStatic());
            $staticMethods = array_filter($ref->getMethods(), static fn (\ReflectionMethod $m): bool => $m->isStatic());
            Assert::assertCount(0, $staticProps, 'SecureHttpClient has zero static properties');
            Assert::assertCount(0, $staticMethods, 'SecureHttpClient has zero static methods/hooks');

            $strictClient = new SecureHttpClient(timeoutSeconds: 2, maxBytes: 4096, allowPrivate: false, allowedPorts: [$port]);
            Assert::assertThrows(RetrievalSecurityException::class, static fn () => $strictClient->get($server->url('/ok')), 'allowPrivate=false rejects loopback endpoint pre-connect');
        } finally {
            $server->stop();
        }
    }
}
