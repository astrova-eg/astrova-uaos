<?php

declare(strict_types=1);

namespace UniversalAgentOS\Tests\Unit;

use UniversalAgentOS\Research\Contracts\ResearchEngineInterface;
use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Research\Models\ResearchDossier;
use UniversalAgentOS\Research\Models\ResearchRequest;
use UniversalAgentOS\Runtime\Orchestrator;
use UniversalAgentOS\Runtime\PathResolver;
use UniversalAgentOS\Runtime\TaskEnvelope;
use UniversalAgentOS\Tests\Assert;

class OrchestratorTest
{
    public static function run(): void
    {
        $tmpDir = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'uaos_orch_unit_' . bin2hex(random_bytes(4));
        mkdir($tmpDir . '/.agent-os/audit/runs', 0755, true);
        try {
        $resolver = new PathResolver(projectRootDir: $tmpDir);

        $clearedEngine = new class implements ResearchEngineInterface {
            public function conductResearch(ResearchRequest $request): ResearchDossier {
                return (new ResearchDossier(
                    dossierId: 'DOS-TEST-ORCH-01',
                    taskId: $request->taskId,
                    projectIdentity: 'Core',
                    researchDepth: DepthProfile::LEVEL_L1,
                    researchedAt: gmdate('Y-m-d\TH:i:s\Z'),
                    expiresAt: gmdate('Y-m-d\TH:i:s\Z', time() + 86400),
                    gate0Status: ResearchDossier::GATE_STATUS_PASSED
                ))->seal();
            }
            public function getValidDossier(string $researchId): ?ResearchDossier { return null; }
            public function verifyClearance(string $taskId): Gate0ClearanceResult {
                return Gate0ClearanceResult::passed($taskId, 'DOS-TEST-ORCH-01', hash('sha256', 'dossier'));
            }
        };

        $orchestrator = new Orchestrator($resolver, researchEngine: $clearedEngine);

        $task = new TaskEnvelope('TASK-ORCH-001', 'Perform security audit and compliance verification');
        $plan = $orchestrator->planTask($task);

        Assert::assertEquals('AUD-001', $plan['agent_id'], "Task classifier maps security audit to AUD-001");
        Assert::assertEquals('dept-m-independent-audit', $plan['department_id'], "Maps to Department M");
        Assert::assertStringContains('SECTION 1: SHARED AGENT GOVERNANCE CORE', $plan['compiled_prompt'], "Compiled prompt has Section 1");
        Assert::assertStringContains('SECTION 2.5: ACTIVE PROJECT TECHNOLOGY PROFILE', $plan['compiled_prompt'], "Compiled prompt has Section 2.5");

        // Unwired Orchestrator (lacking GateCoordinator & VerificationRunner) MUST fail closed rather than faking success
        $execResult = $orchestrator->execute($task);
        Assert::assertFalse($execResult->isSuccess(), "Unwired Orchestrator execution does not return fake success");
        Assert::assertEquals('BLOCKED', $execResult->status, "Unwired Orchestrator returns BLOCKED when gates/verification unwired");
        Assert::assertEquals(2, $execResult->exitCode, "Unwired execution exit code is 2");

        // Verification: missing research engine fails closed for tasks requiring research
        $unwiredOrchestrator = new Orchestrator($resolver);
        $blockedPlan = $unwiredOrchestrator->planTask($task);
        Assert::assertTrue($blockedPlan['gate_0_blocked'], "Gate 0 is blocked when research engine is absent");
        Assert::assertTrue($blockedPlan['compiled_prompt'] === null, "Compiled prompt is suppressed when Gate 0 blocked");
        $blockedResult = $unwiredOrchestrator->execute($task);
        Assert::assertEquals('BLOCKED', $blockedResult->status, "Execution status is BLOCKED without research engine");
        Assert::assertEquals(2, $blockedResult->exitCode, "Exit code is 2 for blocked execution");

        // Verification: L0 exemption is preserved in planTask() while unwired execute() still blocks cleanly
        $l0Task = new TaskEnvelope('TASK-ORCH-L0', 'Fix typo in documentation comment');
        $l0Plan = $unwiredOrchestrator->planTask($l0Task);
        Assert::assertFalse($l0Plan['gate_0_blocked'], "Gate 0 is exempt for L0 task");
        Assert::assertTrue($l0Plan['compiled_prompt'] !== null, "Prompt is compiled for L0 exempt task");
        $l0Result = $unwiredOrchestrator->execute($l0Task);
        Assert::assertEquals('BLOCKED', $l0Result->status, "L0 execution without GateCoordinator/VerificationRunner fails closed");
        Assert::assertEquals(2, $l0Result->exitCode, "L0 unwired exit code is 2");
        Assert::assertEquals('EXEMPT', $l0Result->telemetry['gate_0_status'] ?? '', "Telemetry preserves EXEMPT status");
        } finally {
            $it = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($tmpDir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
            foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : (@chmod($f->getPathname(), 0666) && @unlink($f->getPathname())); }
            @rmdir($tmpDir);
        }
    }
}
