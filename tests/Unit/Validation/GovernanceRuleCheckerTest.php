<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Validation;

use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;
use UniversalAgentOS\Tests\Assert;
use UniversalAgentOS\Validation\BladeExecutableExtractor;
use UniversalAgentOS\Validation\GovernanceRuleChecker;
use UniversalAgentOS\Validation\PhysicalLineCounter;

/**
 * Verifies Section 6.1 8-vector line counting, Blade extraction, Tier C signed baseline,
 * expired/unsigned exceptions, production decoupling, and CSV/JSON reporting (REM-C-04).
 */
final class GovernanceRuleCheckerTest
{
    public static function run(): void
    {
        $counter = new PhysicalLineCounter();
        $vectors = ["" => 0, "a" => 1, "a\n" => 1, "\n" => 1, "\n\n" => 2, "a\r\nb\r\n" => 2, "a\rb\r" => 2, "a\n\n\n" => 3];
        foreach ($vectors as $input => $expected) {
            Assert::assertEquals($expected, $counter->countString($input), 'Section 6.1 physical line vector match');
        }

        $blade = new BladeExecutableExtractor($counter);
        $tpl = "@php\n\$x = 1;\n\$y = 2;\n@endphp\n<script type=\"application/ld+json\">\n" . str_repeat("{\"k\":1},\n", 200) . "</script>\n<script>\nconsole.log(1);\n</script>\n";
        Assert::assertEquals(3, $blade->inspectBlade($tpl)['executable_lines'], 'Blade counts executable @php+<script> only, skipping ld+json');

        $tmp = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_c04_' . bin2hex(random_bytes(4));
        mkdir($tmp . '/.agent-os/.secrets/public', 0755, true);
        mkdir($tmp . '/.agent-os/governance', 0755, true);
        mkdir($tmp . '/config', 0755, true);
        mkdir($tmp . '/app', 0755, true);
        try {
            $kp = sodium_crypto_sign_keypair();
            $pkB64 = base64_encode(sodium_crypto_sign_publickey($kp));
            $sk = sodium_crypto_sign_secretkey($kp);
            file_put_contents($tmp . '/.agent-os/.secrets/public/trusted-keys.json', json_encode(['keys' => [[
                'key_id' => 'human-gov-1', 'alg' => 'Ed25519', 'purpose' => 'GOVERNANCE', 'public_key_b64' => $pkB64, 'status' => 'active',
            ]]]));

            $configDb = "<?php\n" . str_repeat("// baseline\n", 180);
            file_put_contents($tmp . '/config/database.php', $configDb);
            $codec = new CanonicalJsonCodec();
            $filesMap = ['config/database.php' => hash('sha256', $configDb)];
            $filesObj = (object)$filesMap;
            $sigRaw = sodium_crypto_sign_detached("UAOS-HOST-BASELINE-V1\n" . $codec->encodeObjectMap(['files' => $filesObj]), $sk);
            $sig = rtrim(strtr(base64_encode($sigRaw), '+/', '-_'), '=');
            file_put_contents($tmp . '/.agent-os/governance/host-baseline-manifest.json', json_encode([
                'files' => $filesMap, 'key_id' => 'human-gov-1', 'signature_b64u' => $sig,
            ]));

            file_put_contents($tmp . '/composer.json', json_encode(['require' => ['php' => '>=8.2']]));
            $res = new PathResolver(projectRootDir: $tmp);
            $checker = new GovernanceRuleChecker($tmp, $res);
            $okReport = $checker->checkAll($tmp);
            Assert::assertTrue($okReport->passed, 'Tier C signed baseline config/database.php (>150 lines) passes cleanly');

            // 1. Tampering 1 byte of Tier C baseline triggers violation
            file_put_contents($tmp . '/config/database.php', $configDb . "// x\n");
            Assert::assertFalse($checker->checkAll($tmp)->passed, 'Modified Tier C baseline fails 150-line check');
            file_put_contents($tmp . '/config/database.php', $configDb);

            // 2. Fake @generated comment & expired/unsigned exception fail closed
            $oversizedApp = "<?php\n// @generated\n" . str_repeat("\$a = 1;\n", 160);
            file_put_contents($tmp . '/app/HugeService.php', $oversizedApp);
            file_put_contents($tmp . '/.agent-os/governance/file-size-exceptions.json', json_encode(['exceptions' => [[
                'file_path' => 'app/HugeService.php', 'tier' => 'Tier B', 'approved_max_lines' => 200,
                'baseline_sha256' => hash('sha256', $oversizedApp), 'architectural_justification' => 'x',
                'why_split_degrades_cohesion' => 'y', 'approver_identity' => 'ARCH-001',
                'review_expiry_stage' => 14, 'review_expiry_utc' => '2030-01-01T00:00:00Z',
                'external_ed25519_sig' => 'bad', 'key_id' => 'human-gov-1',
            ]]]));
            $failEx = $checker->verifyLineCeiling('app/HugeService.php', $tmp);
            Assert::assertEquals('INVALID_OR_EXPIRED_SIZE_EXCEPTION', $failEx['exception_status'], 'AI-authored / bad-sig exception rejected');
            @unlink($tmp . '/app/HugeService.php');

            // 3. ProductionCouplingScanner blocks UAOS in app/, composer.json::require, bootstrap/providers.php
            file_put_contents($tmp . '/app/LeakyController.php', "<?php\nuse UniversalAgentOS\\Laravel\\RunnerBridgeClient;\n");
            mkdir($tmp . '/bootstrap', 0755, true);
            file_put_contents($tmp . '/bootstrap/providers.php', "<?php\nreturn [UniversalAgentOS\\Laravel\\UniversalAgentOSServiceProvider::class];\n");
            file_put_contents($tmp . '/composer.json', json_encode(['require' => ['universal-agent-os/agent-os' => '^2.0']]));
            $coupling = $checker->checkProductionDecoupling($tmp);
            Assert::assertTrue(count($coupling) >= 3, 'ProductionCouplingScanner catches app/, providers.php, and composer::require');

            $exported = $checker->exportReports($checker->checkAll($tmp), $tmp . '/out');
            Assert::assertTrue(is_file($exported['json']) && is_file($exported['csv']), 'JSON and CSV governance reports exported');
        } finally {
            self::rmDir($tmp);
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
