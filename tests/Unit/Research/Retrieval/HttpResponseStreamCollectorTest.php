<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Research\Retrieval;

use UniversalAgentOS\Research\Retrieval\HttpResponseStreamCollector;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies REM-H-07 streaming HTTP header/body quotas, 1xx interim resets, and cancellation aborts.
 */
final class HttpResponseStreamCollectorTest
{
    public static function run(): void
    {
        // 1. Exact body quota succeeds and independent header quota does not eat body budget
        $c1 = new HttpResponseStreamCollector(maxBodyBytes: 10, maxHeaderBytes: 256);
        foreach (["HTTP/1.1 100 Continue\r\n", "X-Temp: ignored\r\n", "\r\n", "HTTP/1.1 200 OK\r\n", "Content-Type: text/plain\r\n", "X-Real: ok\r\n", "\r\n"] as $h) {
            Assert::assertTrue($c1->consumeHeaderLine($h) > 0, 'Header line accepted cleanly');
        }
        Assert::assertEquals(['content-type' => 'text/plain', 'x-real' => 'ok'], $c1->getHeaders(), 'Interim 100 Continue headers reset cleanly');
        Assert::assertEquals(5, $c1->consumeBodyChunk('Hello'), 'First 5-byte chunk accepted');
        Assert::assertEquals(5, $c1->consumeBodyChunk('World'), 'Exact 10-byte boundary accepted');
        Assert::assertEquals('HelloWorld', $c1->takeBody(), 'Body extracted cleanly');

        // 2. Overflow +1 byte aborts BEFORE appending excess chunk & releases partial chunks immediately
        $c2 = new HttpResponseStreamCollector(maxBodyBytes: 10, maxHeaderBytes: 256);
        Assert::assertEquals(8, $c2->consumeBodyChunk('12345678'), 'Initial chunk accepted');
        Assert::assertEquals(0, $c2->consumeBodyChunk('901'), 'Oversize chunk returns 0 immediately before append');
        Assert::assertEquals(HttpResponseStreamCollector::ABORT_BODY_LIMIT, $c2->getAbortReason(), 'Body limit reason latched');
        Assert::assertEquals('', $c2->takeBody(), 'Partial chunks freed immediately on overflow');

        // 3. Header bomb aborts independently on header ceiling
        $c3 = new HttpResponseStreamCollector(maxBodyBytes: 1024, maxHeaderBytes: 32);
        Assert::assertTrue($c3->consumeHeaderLine("HTTP/1.1 200 OK\r\n") > 0, 'Initial status fits header limit');
        Assert::assertEquals(0, $c3->consumeHeaderLine('X-Bomb: ' . str_repeat('Z', 40) . "\r\n"), 'Oversize header line returns 0');
        Assert::assertEquals(HttpResponseStreamCollector::ABORT_HEADER_LIMIT, $c3->getAbortReason(), 'Header limit reason latched');

        // 4. Cooperative cancellation aborts mid-stream and via progress check
        $cancelled = false;
        $c4 = new HttpResponseStreamCollector(maxBodyBytes: 1024, maxHeaderBytes: 256, shouldAbort: static function () use (&$cancelled): bool { return $cancelled; });
        Assert::assertEquals(4, $c4->consumeBodyChunk('part'), 'Chunk ok prior to cancel');
        Assert::assertEquals(0, $c4->checkProgressCancel(), 'Progress check 0 before cancel');
        $cancelled = true;
        Assert::assertEquals(1, $c4->checkProgressCancel(), 'Progress check returns 1 when cancelled');
        Assert::assertEquals(HttpResponseStreamCollector::ABORT_CANCELLED, $c4->getAbortReason(), 'Cancellation reason latched');
        Assert::assertEquals('', $c4->takeBody(), 'Buffers released on cancellation');
    }
}
