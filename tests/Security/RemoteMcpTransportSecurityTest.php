<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

require_once dirname(__DIR__, 2) . '/verification/Fixtures/DiagnosticMcpServer.php';

use UniversalAgentOS\Contracts\Retrieval\CurlRuntimeProbeInterface;
use UniversalAgentOS\Contracts\Retrieval\DnsResolverInterface;
use UniversalAgentOS\Exceptions\McpException;
use UniversalAgentOS\Mcp\McpMessage;
use UniversalAgentOS\Mcp\StreamableHttpTransport;
use UniversalAgentOS\Tests\Assert;
use UniversalAgentOS\Verification\Fixtures\DiagnosticMcpServer;

class RemoteMcpTransportSecurityTest
{
    public static function run(): void
    {
        $curlTrue = new class implements CurlRuntimeProbeInterface { public function isAvailable(): bool { return true; } };
        $curlFalse = new class implements CurlRuntimeProbeInterface { public function isAvailable(): bool { return false; } };

        $transport = new StreamableHttpTransport('http://127.0.0.1:8080/mcp', [], 10, true, curlProbe: $curlTrue);
        Assert::assertTrue($transport->isOpen(), '1. Transport opens when cURL is available');
        Assert::assertEquals('streamable_http', $transport->getDiagnostics()['transport'], '1b. Diagnostic reports streamable_http');
        $transport->close();

        Assert::assertThrows(McpException::class, static function () use ($curlFalse) {
            new StreamableHttpTransport('https://example.com/mcp', curlProbe: $curlFalse);
        }, '2 & 3. Remote HTTP MCP constructor fails closed with McpException when cURL is unavailable');

        $localServer = new DiagnosticMcpServer();
        try {
            $initReq = McpMessage::request(1, 'initialize', ['protocolVersion' => '2024-11-05', 'capabilities' => ['tools' => []], 'clientInfo' => ['name' => 'LocalNoCurlClient', 'version' => '1.0']]);
            $initResp = McpMessage::fromJson($localServer->handleJsonRpc($initReq->toJson()));
            Assert::assertEquals(1, $initResp->id, '4. Local STDIO MCP initializes cleanly without cURL');
            Assert::assertTrue(isset($initResp->result['serverInfo']), '4b. Local MCP capability negotiation succeeds without cURL');
            $callResp = McpMessage::fromJson($localServer->handleJsonRpc(McpMessage::request(2, 'tools/call', ['name' => 'test_read', 'arguments' => ['key' => 'local_key']])->toJson()));
            Assert::assertFalse($callResp->result['isError'], '4c. Local MCP tool call operates normally without cURL');
        } finally {
            $localServer->cleanup();
        }

        $mockTransport = new StreamableHttpTransport('http://127.0.0.1:8080/mcp', [], 10, true, curlProbe: $curlTrue);
        foreach (['http://10.0.0.1/evil', 'http://192.168.1.1/admin', 'http://[::1]/mcp', 'http://169.254.169.254/latest/meta-data/'] as $evil) {
            $redir = $mockTransport->resolveRedirectUrl('https://api.example.com/mcp', $evil);
            Assert::assertThrows(McpException::class, static fn () => $mockTransport->assertValidEndpoint($redir, false), "SSRF redirect blocked: {$evil}");
        }

        $mixedDns = new class implements DnsResolverInterface {
            public function resolve(string $host): array { return ['93.184.216.34', '10.0.0.99']; }
        };
        $mixedTransport = new StreamableHttpTransport('http://127.0.0.1:8080/mcp', [], 10, true, dnsResolver: $mixedDns, curlProbe: $curlTrue);
        Assert::assertThrows(McpException::class, static fn () => $mixedTransport->assertValidEndpoint('http://mixed-dns.example.com/mcp', false), '8. Multi-record DNS containing private IP blocked');

        Assert::assertTrue($mockTransport->isCurlAvailable(), '9. cURL probe reports active');
        Assert::assertEquals('https://api.example.com/v2/mcp', $mockTransport->resolveRedirectUrl('https://api.example.com/api/v1/mcp', '/v2/mcp'), '10. Relative redirect URL resolved cleanly');
        $mockTransport->close();
        $mixedTransport->close();
    }
}
