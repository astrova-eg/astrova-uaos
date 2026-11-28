<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Adapters;

use UniversalAgentOS\Adapters\CliAdapter;
use UniversalAgentOS\Adapters\Context\AgentContextLoader;
use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\SkillEngine;
use UniversalAgentOS\Runtime\TaskEnvelope;
use UniversalAgentOS\Security\Gate4Verifier;
use UniversalAgentOS\Security\Gateway\ToolGatewayFactory;
use UniversalAgentOS\Security\Keys\PinnedEd25519KeyProvider;
use UniversalAgentOS\Security\PathValidator;
use UniversalAgentOS\Security\PersistentNonceStore;
use UniversalAgentOS\Security\Win32\Win32FsGuard;
use UniversalAgentOS\Tests\Assert;

/**
 * Verifies REM-H-01: canonical agent/charter/skill context resolution, zero A01 fallback, and non-null gateways.
 */
final class AgentContextLoaderAndAdapterTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_h01_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/state', 0755, true);
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        file_put_contents($tmp . '/composer.json', '{}');

        try {
            $res = new PathResolver(projectRootDir: $tmp, programDataBaseDir: $tmp . '/pd');
            $pv = new PathValidator($res);
            $guard = new Win32FsGuard();
            $audit = new JsonlAuditLogWriter($res);
            $nonces = new PersistentNonceStore($res, $guard);
            $verifier = new Gate4Verifier($res, $nonces, $pv, new PinnedEd25519KeyProvider($res), $audit);
            $authority = new AuthorityPolicyValidator($res, $audit);
            $gateway = ToolGatewayFactory::build($res, $pv, $verifier, $audit, $nonces, $guard);
            $loader = new AgentContextLoader($res, $authority, new SkillEngine($res, $authority), $audit);
            $cli = new CliAdapter($res, $gateway, $loader);

            Assert::assertThrows(\TypeError::class, static fn () => new CliAdapter($res, null, $loader), 'Nullable ToolGateway rejected at constructor');
            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $cli->prepareContext(new TaskEnvelope('T-NULL', 'Work', null)), 'Null agentId denied without A01 fallback');
            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $cli->prepareContext(new TaskEnvelope('T-A01', 'Work', 'A01')), 'Legacy A01 agentId rejected fail-closed');
            Assert::assertThrows(AuthorizationDeniedException::class, static fn () => $cli->prepareContext(new TaskEnvelope('T-BAD', 'Work', 'FAKE-999')), 'Unregistered agentId rejected fail-closed');

            $prompt = $cli->prepareContext(new TaskEnvelope('T-LCOR', 'Refactor Laravel service provider container bindings safely.', 'LCOR-001', 4));
            Assert::assertFalse(str_contains($prompt, 'Active execution persona.'), 'No placeholder persona text emitted');
            Assert::assertFalse(str_contains($prompt, 'Standard departmental boundary instructions.'), 'No placeholder department charter emitted');
            Assert::assertStringContains('Laravel Core Engineer', $prompt, 'Canonical LCOR-001 Markdown spec loaded');
            Assert::assertStringContains('Department D', $prompt, 'Canonical DEPT-D charter Markdown loaded');
            Assert::assertStringContains('# SECTION 6: RELEVANT ENGINEERING SKILLS', $prompt, 'Skills section included in compiled prompt');

            $orchCtx = $loader->loadContext(new TaskEnvelope('T-ORCH', 'Coordinate stage handoff', 'ORCH-001'));
            Assert::assertEquals('DEPT-A', $orchCtx->departmentId, 'ORCH-001 resolved to canonical DEPT-A');
            Assert::assertTrue(strlen($orchCtx->agentSpecMarkdown) > 100 && strlen($orchCtx->departmentCharterMarkdown) > 100, 'Authentic non-empty agent & charter Markdown loaded');
        } finally {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmp, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST) as $f) {
                $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname()));
            }
            @rmdir($tmp);
        }
    }
}
