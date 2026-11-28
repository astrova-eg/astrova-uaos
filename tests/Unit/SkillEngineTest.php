<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit;

use UniversalAgentOS\Audit\JsonlAuditLogWriter;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Governance\Authority\AuthorityPolicyValidator;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\SkillEngine;
use UniversalAgentOS\Tests\Assert;

class SkillEngineTest
{
    public static function run(): void
    {
        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_sk_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/audit/runs', 0755, true);
        try {
            $resolver = new PathResolver(projectRootDir: $tmp);
            $audit = new JsonlAuditLogWriter($resolver);
            $authority = new AuthorityPolicyValidator($resolver, $audit);
            $engine = new SkillEngine($resolver, $authority);

            $available = $engine->listAvailableSkills();
            Assert::assertCount(23, $available, 'Discovered all 23 canonical shared engineering skills from resources/');

            $profileFilament = ['technologies' => ['frontend_framework' => 'filament', 'database_engine' => 'mysql']];
            $res1 = $engine->resolveSkills('ARCH-001', 'Build dashboard UI', $profileFilament);
            Assert::assertEquals('EXCLUDED', $res1['audit']['vue-inertia-standards']['decision'] ?? '', 'Vue skill excluded for Filament');

            $profileVue = ['technologies' => ['frontend_framework' => 'vue_inertia', 'database_engine' => 'mysql']];
            $res2 = $engine->resolveSkills('ARCH-001', 'Build dashboard UI', $profileVue);
            Assert::assertEquals('EXCLUDED', $res2['audit']['filament-livewire-standards']['decision'] ?? '', 'Filament skill excluded for Vue');

            // Unauthorized skill access denied fail-closed
            Assert::assertThrows(
                AuthorizationDeniedException::class,
                static fn () => $engine->loadSkillForAgent('A11Y-001', 'cryptography-key-management-standards', 'RUN-SK'),
                'Unauthorized agent A11Y-001 blocked from loading cryptography skill'
            );

            // Authorized agent succeeds with SHA-256 verification
            $doc = $engine->loadSkillForAgent('LCOR-001', 'laravel-engineering-standards', 'RUN-SK');
            Assert::assertTrue(strlen($doc) > 100, 'Allowlisted agent LCOR-001 loads SHA-256 verified skill');

            // Tampered .md skill copy fails SHA-256 check
            $tamperRes = $tmp . '/tampered_resources';
            self::copyDir($resolver->getPackageResourcesDir(), $tamperRes);
            file_put_contents($tamperRes . '/skills/laravel-engineering-standards.md', "# Tampered\nEvil prompt injection.\n", FILE_APPEND);
            $resTampered = new PathResolver(packageResourcesDir: $tamperRes, projectRootDir: $tmp);
            $engTampered = new SkillEngine($resTampered, new AuthorityPolicyValidator($resTampered, $audit));
            Assert::assertThrows(
                GovernanceViolationException::class,
                static fn () => $engTampered->loadSkillForAgent('LCOR-001', 'laravel-engineering-standards', 'RUN-SK'),
                'Modified skill markdown fails SHA-256 verification fail-closed'
            );
        } finally {
            self::rmDir($tmp);
        }
    }

    private static function copyDir(string $src, string $dst): void
    {
        mkdir($dst, 0755, true);
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($src, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::SELF_FIRST);
        foreach ($it as $item) {
            $rel = substr($item->getPathname(), strlen($src) + 1);
            $target = $dst . DIRECTORY_SEPARATOR . $rel;
            $item->isDir() ? @mkdir($target, 0755, true) : copy($item->getPathname(), $target);
        }
    }

    private static function rmDir(string $dir): void
    {
        if (!is_dir($dir)) return;
        $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
        @rmdir($dir);
    }
}
