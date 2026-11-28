<?php

declare(strict_types=1);

namespace UniversalAgentOS\Verification;

use UniversalAgentOS\Audit\AuditSecretRedactor;
use UniversalAgentOS\DTO\ProcessExecutionResult;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\DTO\VerificationRunResult;

/**
 * Parses verification outputs, enforces Section 19 zero-skip rules, redacts secrets, and hashes raw logs (REM-D-04).
 */
final class VerificationOutputParser
{
    public function __construct(
        private readonly AuditSecretRedactor $redactor = new AuditSecretRedactor()
    ) {
    }

    public function parse(
        VerificationCategory $category,
        ProcessExecutionResult $processResult,
        string $verificationId,
        string $runId
    ): VerificationRunResult {
        $rawCombined = $processResult->stdout . ($processResult->stderr !== '' ? "\n" . $processResult->stderr : '');
        $sha256 = hash('sha256', $rawCombined);
        $redacted = $this->redactor->sanitizeString($rawCombined);
        $snippet = mb_substr(trim($redacted), 0, 1000);

        $metrics = $this->extractMetrics($category, $processResult->stdout, $processResult->exitCode);
        $now = gmdate('Y-m-d\TH:i:s\Z');

        if ($processResult->timedOut) {
            return new VerificationRunResult($verificationId, $runId, $category, 'FAILED', $metrics['passed'], max(1, $metrics['failed']), $metrics['skipped'], $processResult->exitCode, $sha256, $snippet, $processResult->durationMs, $now, 'VERIFICATION_TIMEOUT');
        }
        if ($metrics['skipped'] > 0) {
            return new VerificationRunResult($verificationId, $runId, $category, 'FAILED', $metrics['passed'], $metrics['failed'], $metrics['skipped'], $processResult->exitCode, $sha256, $snippet, $processResult->durationMs, $now, 'SKIPPED_CHECKS_FORBIDDEN');
        }
        if ($processResult->exitCode !== 0 || $metrics['failed'] > 0) {
            return new VerificationRunResult($verificationId, $runId, $category, 'FAILED', $metrics['passed'], max(1, $metrics['failed']), $metrics['skipped'], $processResult->exitCode, $sha256, $snippet, $processResult->durationMs, $now, 'VERIFICATION_FAILED');
        }
        if ($metrics['passed'] <= 0) {
            return new VerificationRunResult($verificationId, $runId, $category, 'FAILED', 0, 1, 0, $processResult->exitCode, $sha256, $snippet, $processResult->durationMs, $now, 'ZERO_ASSERTIONS_REJECTED');
        }

        return new VerificationRunResult($verificationId, $runId, $category, 'PASSED', $metrics['passed'], 0, 0, 0, $sha256, $snippet, $processResult->durationMs, $now, null);
    }

    /** @return array{passed: int, failed: int, skipped: int} */
    private function extractMetrics(VerificationCategory $category, string $stdout, int $exitCode): array
    {
        if (preg_match('/\{[^{}]*"passed"\s*:\s*\d+[^{}]*\}/s', $stdout, $jm)) {
            $decoded = json_decode($jm[0], true);
            if (is_array($decoded)) {
                return [
                    'passed' => max(0, (int)($decoded['passed'] ?? 0)),
                    'failed' => max(0, (int)($decoded['failed'] ?? 0) + (int)($decoded['errors'] ?? 0)),
                    'skipped' => max(0, (int)($decoded['skipped'] ?? 0) + (int)($decoded['incomplete'] ?? 0) + (int)($decoded['risky'] ?? 0)),
                ];
            }
        }
        if (preg_match('/Passed:\s*(\d+).*?Failed:\s*(\d+)/s', $stdout, $um)) {
            $skipped = preg_match('/Skipped:\s*(\d+)/i', $stdout, $sm) ? (int)$sm[1] : 0;
            return ['passed' => (int)$um[1], 'failed' => (int)$um[2], 'skipped' => $skipped];
        }
        if (preg_match('/Tests:\s*(\d+)(?:,\s*Assertions:\s*\d+)?(.*)/i', $stdout, $pm)) {
            $tail = $pm[2];
            $fail = (preg_match('/Failures:\s*(\d+)/i', $tail, $m) ? (int)$m[1] : 0) + (preg_match('/Errors:\s*(\d+)/i', $tail, $m2) ? (int)$m2[1] : 0);
            $skip = (preg_match('/Skipped:\s*(\d+)/i', $tail, $m3) ? (int)$m3[1] : 0)
                + (preg_match('/Incomplete:\s*(\d+)/i', $tail, $m4) ? (int)$m4[1] : 0)
                + (preg_match('/Risky:\s*(\d+)/i', $tail, $m5) ? (int)$m5[1] : 0);
            return ['passed' => max(0, (int)$pm[1] - $fail - $skip), 'failed' => $fail, 'skipped' => $skip];
        }
        if (preg_match('/skipped="(\d+)"/i', $stdout, $xm)) {
            $fail = preg_match('/failures="(\d+)"/i', $stdout, $fm) ? (int)$fm[1] : 0;
            $tests = preg_match('/tests="(\d+)"/i', $stdout, $tm) ? (int)$tm[1] : 0;
            return ['passed' => max(0, $tests - $fail - (int)$xm[1]), 'failed' => $fail, 'skipped' => (int)$xm[1]];
        }
        if (in_array($category, [VerificationCategory::BEHAVIORAL_SUITE, VerificationCategory::SECURITY_SUITE], true)) {
            return ['passed' => 0, 'failed' => $exitCode !== 0 ? 1 : 0, 'skipped' => preg_match('/\b(skipped|incomplete)\b/i', $stdout) ? 1 : 0];
        }
        return ['passed' => $exitCode === 0 ? 1 : 0, 'failed' => $exitCode !== 0 ? 1 : 0, 'skipped' => 0];
    }
}
