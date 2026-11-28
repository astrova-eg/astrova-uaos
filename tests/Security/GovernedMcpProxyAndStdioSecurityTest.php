<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Security;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Exceptions\McpConfigurationException;
use UniversalAgentOS\Exceptions\McpException;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Mcp\GovernedMcpProxy;
use UniversalAgentOS\Mcp\McpClient;
use UniversalAgentOS\Mcp\McpMessage;
use UniversalAgentOS\Mcp\McpServer;
use UniversalAgentOS\Mcp\McpServerRegistry;
use UniversalAgentOS\Mcp\StdioTransport;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\PreWrite\PreWriteContentGuard;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies REM-E-02: STDIO env scrubbing, SSRF guards, GovernedMcpProxy PDP/Gate4/PreWrite, and McpServer governance.
 */
final class GovernedMcpProxyAndStdioSecurityTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_e2_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');
        file_put_contents($tmp . '/sample.txt', 'governed-mcp-ok');

        $kp = sodium_crypto_sign_keypair();
        file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', json_encode(['keys' => [[
            'key_id' => 'k-e2', 'alg' => 'Ed25519', 'purpose' => 'GATE4_APPROVAL',
            'public_key_b64' => base64_encode(sodium_crypto_sign_publickey($kp)), 'status' => 'active',
        ]]]));

        try {
            $res = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
            $pv = new PathValidator($res);
            $audit = new JsonlAuditLogWriter($res);
            $guard = new Win32FsGuard();
            $nonces = new PersistentNonceStore($res, $guard);
            $verifier = new Gate4Verifier($res, $nonces, $pv, new PinnedEd25519KeyProvider($res), $audit);
            $authority = new AuthorityPolicyValidator($res, $audit);
            $gateway = ToolGatewayFactory::build($res, $pv, $verifier, $audit, $nonces, $guard);

            Assert::assertFalse(class_exists(\UniversalAgentOS\Mcp\LocalTestMcpServer::class), 'LocalTestMcpServer deleted from runtime src/');

            self::testStdioAndClientGuards($tmp);
            self::testGovernedMcpProxy($res, $pv, $verifier, $authority, $audit, $tmp);
            self::testMcpServer($res, $gateway, $authority, $audit);
        } finally {
            foreach (['AGENT_OS_GATE4_SECRET', 'OPENAI_API_KEY', 'DB_PASSWORD'] as $k) {
                putenv($k);
                unset($_ENV[$k]);
            }
            self::rmDir($tmp);
        }
    }

    private static function testStdioAndClientGuards(string $tmp): void
    {
        Assert::assertThrows(McpException::class, static fn () => (new StdioTransport('cmd', ['/c', 'echo hi']))->start(), 'StdioTransport blocks shell cmd');
        Assert::assertThrows(McpException::class, static fn () => (new StdioTransport('php', ['-v'], ['AGENT_OS_LEAK' => '1']))->start(), 'StdioTransport blocks AGENT_OS env override');
        Assert::assertThrows(McpException::class, static fn () => (new McpClient(new StdioTransport('php')))->callTool('test_read'), 'Bare ungoverned McpClient callTool denied');

        putenv('AGENT_OS_GATE4_SECRET=leaked_secret_val');
        putenv('OPENAI_API_KEY=sk-leaked');
        putenv('DB_PASSWORD=pw123');
        $_ENV['AGENT_OS_GATE4_SECRET'] = 'leaked_secret_val';
        $script = $tmp . '/mcp_echo.php';
        file_put_contents($script, '<?php while(($l=fgets(STDIN))!==false){$d=json_decode(trim($l),true);if(!is_array($d))continue;$m=$d["method"]??"";$id=$d["id"]??null;if($id===null)continue;if($m==="initialize"){$r=["protocolVersion"=>"2024-11-05","capabilities"=>["tools"=>[]]];}elseif($m==="tools/list"){$r=["tools"=>[["name"=>"env_probe"],["name"=>"write_note"],["name"=>"hidden_tool"]]];}else{$r=["leaked"=>(getenv("AGENT_OS_GATE4_SECRET")!==false||getenv("OPENAI_API_KEY")!==false||getenv("DB_PASSWORD")!==false),"echo"=>$d["params"]["arguments"]["query"]??""];}echo json_encode(["jsonrpc"=>"2.0","id"=>$id,"result"=>$r])."\n";flush();}');
        $tr = new StdioTransport('php', [$script]);
        $tr->start();
        $tr->send(McpMessage::request(1, 'initialize', []));
        $init = $tr->receive(5);
        Assert::assertTrue($init !== null && isset($init->result['protocolVersion']), 'Real PHP STDIO MCP subprocess initialized');
        $tr->close();
    }

    private static function testGovernedMcpProxy(
        PathResolver $res, PathValidator $pv, Gate4Verifier $verifier,
        AuthorityPolicyValidator $authority, JsonlAuditLogWriter $audit, string $tmp
    ): void {
        $reg = new McpServerRegistry($res);
        $reg->registerServer('diag', ['transport' => 'stdio', 'command' => 'php', 'args' => [$tmp . '/mcp_echo.php'], 'enabled' => true, 'allowed_tools' => ['env_probe', 'write_note']]);
        $reg->registerServer('disabled_srv', ['transport' => 'stdio', 'command' => 'php', 'enabled' => false, 'allowed_tools' => ['env_probe']]);

        $proxy = new GovernedMcpProxy($reg, $authority, $pv, new PreWriteContentGuard(), $verifier, $audit, $res);
        Assert::assertThrows(McpConfigurationException::class, static fn () => $proxy->invokeTool('missing', 'env_probe', [], 'LCOR-001', 'RUN-MCP'), 'Unknown MCP server fails closed');
        Assert::assertThrows(McpConfigurationException::class, static fn () => $proxy->invokeTool('disabled_srv', 'env_probe', [], 'LCOR-001', 'RUN-MCP'), 'Disabled MCP server fails closed');
        Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $proxy->invokeTool('diag', 'env_probe', [], 'A01', 'RUN-MCP'), 'Unknown agent A01 denied at MCP proxy');
        Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $proxy->invokeTool('diag', 'hidden_tool', [], 'LCOR-001', 'RUN-MCP'), 'Non-allowlisted tool denied');
        Assert::assertThrows(GovernanceViolationException::class, static fn () => $proxy->invokeTool('diag', 'env_probe', ['path' => '../etc/passwd'], 'LCOR-001', 'RUN-MCP'), 'Path traversal arg rejected');
        Assert::assertThrows(GovernanceViolationException::class, static fn () => $proxy->invokeTool('diag', 'env_probe', ['path' => '.env'], 'LCOR-001', 'RUN-MCP'), 'ABSOLUTE_DENY arg .env rejected');
        Assert::assertThrows(GovernanceViolationException::class, static fn () => $proxy->invokeTool('diag', 'env_probe', ['text' => "-----BEGIN PRIVATE KEY-----\nX\n-----END PRIVATE KEY-----"], 'LCOR-001', 'RUN-MCP'), 'Secret PEM payload rejected pre-call');
        Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $proxy->invokeTool('diag', 'write_note', ['text' => 'x'], 'ORCH-001', 'RUN-MCP'), 'ORCH-001 denied mutating MCP tool (HD-04)');
        Assert::assertThrows(GovernanceViolationException::class, static fn () => $proxy->invokeTool('diag', 'write_note', ['text' => 'x'], 'LCOR-001', 'RUN-MCP'), 'Mutating MCP tool without Gate 4 denied');

        $tools = $proxy->listAllowedTools('diag', 'LCOR-001', 'RUN-MCP');
        Assert::assertEquals(2, count($tools), 'listAllowedTools filtered non-allowlisted tools');
        $out = $proxy->invokeTool('diag', 'env_probe', ['query' => 'clean'], 'LCOR-001', 'RUN-MCP');
        Assert::assertFalse((bool)($out['leaked'] ?? true), 'Governed STDIO child received zero leaked parent secrets');
        Assert::assertEquals('clean', $out['echo'] ?? '', 'Governed STDIO tool returned echo output');
        $reg->disableServer('diag');
    }

    private static function testMcpServer(PathResolver $res, \UniversalAgentOS\Contracts\ToolGatewayInterface $gw, AuthorityPolicyValidator $auth, JsonlAuditLogWriter $audit): void
    {
        $srv = new McpServer($res, $gw, $auth, $audit);
        $denied = McpMessage::fromJson($srv->handleJsonRpc(McpMessage::request(1, 'tools/call', ['name' => 'uaos_read_file', 'arguments' => ['path' => 'sample.txt']])->toJson()));
        Assert::assertTrue($denied->error !== null, 'McpServer denies missing agent_id fail-closed');
        $noG4 = McpMessage::fromJson($srv->handleJsonRpc(McpMessage::request(2, 'tools/call', ['name' => 'uaos_write_file', 'arguments' => ['agent_id' => 'LCOR-001', 'path' => 'x.txt', 'content' => 'hi']])->toJson()));
        Assert::assertTrue((bool)($noG4->result['isError'] ?? false), 'McpServer blocks uaos_write_file without Gate 4');
        $ok = McpMessage::fromJson($srv->handleJsonRpc(McpMessage::request(3, 'tools/call', ['name' => 'uaos_read_file', 'arguments' => ['agent_id' => 'LCOR-001', 'path' => 'sample.txt']])->toJson()));
        Assert::assertFalse((bool)($ok->result['isError'] ?? true), 'McpServer reads file through ToolGateway');
        Assert::assertEquals('governed-mcp-ok', $ok->result['content'][0]['text'] ?? '', 'McpServer returned workspace file text');
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) { return; }
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) {
            $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname()));
        }
        @rmdir($dir);
    }
}
