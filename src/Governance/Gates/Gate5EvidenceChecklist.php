<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Gates;

use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\DTO\VerificationRunResult;
use UniversalAgentOS\Verification\VerificationRunRepository;

/**
 * Verifies complete zero-skip Section 19 verification coverage prior to Gate 5 closure (REM-D-03).
 */
final class Gate5EvidenceChecklist
{
    public function __construct(private readonly VerificationRunRepository $verificationRepo)
    {
    }

    /**
     * @param array<int, VerificationCategory> $requiredCategories
     * @return array{passed: bool, missing: array<int, string>, failed: array<int, string>, verified: array<int, string>}
     */
    public function verifyComplete(string $runId, array $requiredCategories = []): array
    {
        $required = $requiredCategories !== [] ? $requiredCategories : VerificationCategory::cases();
        /** @var array<string, VerificationRunResult> $latestPassed */
        $latestPassed = [];
        /** @var array<string, VerificationRunResult> $latestAny */
        $latestAny = [];

        foreach ($this->verificationRepo->findByRunId($runId) as $row) {
            $key = $row->category->value;
            $latestAny[$key] = $row;
            if ($row->passed()) {
                $latestPassed[$key] = $row;
            }
        }

        $missing = [];
        $failed = [];
        $verified = [];
        foreach ($required as $cat) {
            $val = $cat->value;
            if (isset($latestPassed[$val])) {
                $verified[] = $val;
            } elseif (isset($latestAny[$val])) {
                $failed[] = "{$val}:" . ($latestAny[$val]->reasonCode ?? $latestAny[$val]->status);
            } else {
                $missing[] = $val;
            }
        }

        return [
            'passed' => $missing === [] && $failed === [],
            'missing' => $missing,
            'failed' => $failed,
            'verified' => $verified,
        ];
    }
}
