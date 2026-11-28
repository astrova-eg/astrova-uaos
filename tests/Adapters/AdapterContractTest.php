<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Adapters;

use UniversalAgentOS\Adapters\AdapterRegistry;
use UniversalAgentOS\Adapters\Context\AgentContextLoader;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Contracts\HostCapabilityMap;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\SkillEngine;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;

class AdapterContractTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_adp_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');

        try {
            $resolver = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
            $pv = new PathValidator($resolver);
            $guard = new Win32FsGuard();
            $audit = new JsonlAuditLogWriter($resolver);
            $nonces = new PersistentNonceStore($resolver, $guard);
            $verifier = new Gate4Verifier($resolver, $nonces, $pv, new PinnedEd25519KeyProvider($resolver), $audit);
            $authority = new AuthorityPolicyValidator($resolver, $audit);
            $gateway = ToolGatewayFactory::build($resolver, $pv, $verifier, $audit, $nonces, $guard);
            $ctxLoader = new AgentContextLoader($resolver, $authority, new SkillEngine($resolver, $authority), $audit);
            $registry = new AdapterRegistry($resolver, $gateway, $ctxLoader);

            $adapters = $registry->all();
            Assert::assertTrue(count($adapters) >= 7, 'All 7 platform adapters registered');

            $ag = $registry->get('antigravity');
            Assert::assertTrue($ag->getCapabilities()->supportsNativeSubagents, 'Antigravity supports native subagents');
            Assert::assertEquals(HostCapabilityMap::ENFORCEMENT_ADAPTER, $ag->getCapabilities()->primaryEnforcementCategory, 'Antigravity is Adapter-enforced');
            Assert::assertTrue($registry->get('cursor')->getCapabilities()->supportsMcpTools, 'Cursor supports MCP tools');
            Assert::assertEquals(HostCapabilityMap::ENFORCEMENT_RUNTIME, $registry->get('cursor')->getCapabilities()->primaryEnforcementCategory, 'Cursor MCP is Runtime-enforced');
            Assert::assertTrue($registry->get('windsurf')->getCapabilities()->supportsMcpTools, 'Windsurf supports MCP tools');
            Assert::assertTrue($registry->get('vscode')->getCapabilities()->supportsReadOnlyScoping, 'VS Code supports read-only scoping');
            Assert::assertEquals(HostCapabilityMap::ENFORCEMENT_HOST, $registry->get('jetbrains')->getCapabilities()->primaryEnforcementCategory, 'JetBrains is Host-enforced');
            Assert::assertEquals(HostCapabilityMap::ENFORCEMENT_RUNTIME, $registry->get('cli')->getCapabilities()->primaryEnforcementCategory, 'CLI is Runtime-enforced');

            $tmpExportDir = $tmp . '/exports';
            mkdir($tmpExportDir, 0755, true);
            Assert::assertTrue($ag->exportAgents($tmpExportDir) > 0, 'Antigravity exported agent manifest');
            Assert::assertTrue($registry->get('cursor')->exportAgents($tmpExportDir) > 0, 'Cursor exported .cursor/rules');
            Assert::assertTrue($registry->get('windsurf')->exportAgents($tmpExportDir) > 0, 'Windsurf exported .windsurfrules');
            Assert::assertTrue($registry->get('vscode')->exportAgents($tmpExportDir) > 0, 'VS Code exported .roomodes');
            Assert::assertTrue($registry->get('jetbrains')->exportAgents($tmpExportDir) > 0, 'JetBrains exported .idea tools');
        } finally {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) {
                $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname()));
            }
            @rmdir($tmp);
        }
    }
}
