<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit\Verification;

use UniversalAgentOS\DTO\ProcessExecutionResult;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\Tests\Assert;
use UniversalAgentOS\Verification\VerificationOutputParser;

/**
 * Verifies zero-skip enforcement, secret redaction, and digest calculation in VerificationOutputParser (REM-D-04).
 */
final class VerificationOutputParserTest
{
    public static function run(): void
    {
        $parser = new VerificationOutputParser();

        // 1. Exit 0 with skipped=1 MUST resolve to FAILED (no false green)
        $skippedPhpUnit = new ProcessExecutionResult(0, "OK (10 tests, 10 assertions, Skipped: 1)", '', 45);
        $resSkip = $parser->parse(VerificationCategory::BEHAVIORAL_SUITE, $skippedPhpUnit, 'V-1', 'R-1');
        Assert::assertFalse($resSkip->passed(), 'Exit 0 with Skipped: 1 is rejected as FAILED');
        Assert::assertEquals('SKIPPED_CHECKS_FORBIDDEN', $resSkip->reasonCode, 'Reason code is SKIPPED_CHECKS_FORBIDDEN');
        Assert::assertEquals(1, $resSkip->skippedCount, 'Skipped count preserved accurately');

        // 2. Behavioral suite with unparseable zero-assertion text must fail closed
        $emptyBehavioral = new ProcessExecutionResult(0, 'Done', '', 12);
        $resZero = $parser->parse(VerificationCategory::BEHAVIORAL_SUITE, $emptyBehavioral, 'V-2', 'R-1');
        Assert::assertFalse($resZero->passed(), 'Zero assertions on behavioral suite rejected');
        Assert::assertEquals('ZERO_ASSERTIONS_REJECTED', $resZero->reasonCode, 'Reason code is ZERO_ASSERTIONS_REJECTED');

        // 3. Secrets in stdout/stderr are masked cleanly while sha256 preserves exact raw digest
        $rawOut = '{"passed": 12, "failed": 0, "skipped": 0}' . "\nAuthorization: Bearer supersecret_token_value_12345\nhttps://user:dbpass99@db.internal/";
        $proc = new ProcessExecutionResult(0, $rawOut, '-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----', 30);
        $resClean = $parser->parse(VerificationCategory::SECURITY_SUITE, $proc, 'V-3', 'R-1');
        Assert::assertTrue($resClean->passed(), 'Structured zero-skip security output passes');
        Assert::assertEquals(hash('sha256', $rawOut . "\n" . $proc->stderr), $resClean->stdoutSha256, 'SHA-256 digests raw output');
        Assert::assertFalse(str_contains($resClean->redactedSnippet, 'supersecret_token_value_12345'), 'Bearer token redacted');
        Assert::assertFalse(str_contains($resClean->redactedSnippet, 'dbpass99'), 'URL password redacted');
        Assert::assertFalse(str_contains($resClean->redactedSnippet, 'SECRET'), 'PEM private key redacted');
    }
}
