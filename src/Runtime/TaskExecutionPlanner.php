<?php

declare(strict_types=1);

namespace UniversalAgentOS\Runtime;

use Throwable;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\SkillEngineInterface;
use UniversalAgentOS\Exceptions\AgentOSException;
use UniversalAgentOS\Research\Contracts\ResearchEngineInterface;
use UniversalAgentOS\Research\Engine\ResearchDepthSelector;
use UniversalAgentOS\Research\Models\DepthProfile;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;
use UniversalAgentOS\Research\Models\ResearchRequest;

/**
 * Resolves agent specs, charters, project profiles, skills, RDEI Gate 0 clearance, and PromptBuilder (REM-B-03).
 */
final class TaskExecutionPlanner
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly SkillEngineInterface $skillEngine,
        private readonly ?ResearchEngineInterface $researchEngine = null,
        private readonly TaskClassifier $classifier = new TaskClassifier(),
        private readonly ?PromptBuilder $promptBuilder = null,
        private readonly ReviewRouter $reviewRouter = new ReviewRouter(),
        private readonly ?ConfigurationLoader $configLoader = null,
        private readonly ResearchDepthSelector $depthSelector = new ResearchDepthSelector()
    ) {
    }

    /** @return array<string, mixed> */
    public function buildPlan(TaskEnvelope $task): array
    {
        $agentId = $task->agentId;
        $deptId = null;
        if ($agentId === null || trim($agentId) === '') {
            $classification = $this->classifier->classify($task->taskPrompt);
            $agentId = (string)$classification['recommended_agent'];
            $deptId = (string)$classification['department_id'];
        }

        $resolvedDept = $deptId ?? $this->resolveDepartmentId($agentId);
        $agentSpec = $this->loadAgentSpec($agentId);
        $deptCharter = $this->loadDeptCharter($resolvedDept);
        $profile = $this->loadActiveProfile();

        $dossier = null;
        $gate0Blocked = false;
        $depth = $this->depthSelector->selectDepth($task->taskPrompt, $task->stage, [], $profile);
        if ($depth->level === DepthProfile::LEVEL_L0) {
            $clearance = Gate0ClearanceResult::exempt($task->taskId, 'Task research depth L0 requires no external evidence.');
        } elseif ($this->researchEngine === null) {
            $clearance = Gate0ClearanceResult::blocked($task->taskId, "Gate 0 enforcement failure: Research engine is unavailable or unconfigured for task requiring depth {$depth->level}.", ["Missing mandatory research engine for depth {$depth->level}."], operationalCondition: Gate0ClearanceResult::CONDITION_UNAVAILABLE_DEPENDENCY);
            $gate0Blocked = true;
        } else {
            try {
                $dossier = $this->researchEngine->conductResearch(ResearchRequest::fromTaskEnvelope($task, $depth, $profile));
                $clearance = $this->researchEngine->verifyClearance($task->taskId);
                $gate0Blocked = !$clearance->isCleared();
            } catch (Throwable $e) {
                $clearance = Gate0ClearanceResult::blocked($task->taskId, 'Gate 0 enforcement failure: ' . $e->getMessage(), ['Research execution error: ' . $e->getMessage()], operationalCondition: Gate0ClearanceResult::CONDITION_UNAVAILABLE_DEPENDENCY);
                $gate0Blocked = true;
            }
        }

        $budget = (int)($this->configLoader ?? new ConfigurationLoader($this->pathResolver))->get('orchestration.context_char_budget', 45000);
        $skillResult = $this->skillEngine->resolveSkills($agentId, $task->taskPrompt, $profile, $budget);
        $compiledPrompt = $gate0Blocked ? null : ($this->promptBuilder ?? new PromptBuilder($this->pathResolver))->buildPrompt($agentSpec, $deptCharter, $task->withAgentId($agentId), $profile, $skillResult['skills'], $dossier, $clearance);

        return [
            'task_id' => $task->taskId,
            'agent_id' => $agentId,
            'department_id' => $resolvedDept,
            'stage' => $task->stage,
            'compiled_prompt' => $compiledPrompt,
            'skills_included' => array_keys($skillResult['skills']),
            'skills_audit' => $skillResult['audit'],
            'assigned_auditor' => $this->reviewRouter->routeReview($agentId, $task->stage),
            'gate_0_clearance' => $clearance,
            'gate_0_blocked' => $gate0Blocked,
            'research_dossier' => $dossier,
            'depth' => $depth,
        ];
    }

    private function loadAgentSpec(string $agentId): string
    {
        $custom = $this->pathResolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'agents' . DIRECTORY_SEPARATOR . "{$agentId}.md";
        if (file_exists($custom)) { return (string)file_get_contents($custom); }
        $reg = $this->pathResolver->resolveResourcePath('registry/agent-registry.json');
        if (file_exists($reg)) {
            $data = json_decode((string)file_get_contents($reg), true);
            foreach ((array)($data['agents'] ?? []) as $ag) {
                if (strcasecmp((string)($ag['id'] ?? ''), $agentId) === 0 && !empty($ag['specification_path']) && file_exists($full = $this->pathResolver->resolveResourcePath((string)$ag['specification_path']))) {
                    return (string)file_get_contents($full);
                }
            }
        }
        throw new AgentOSException("Agent specification not found for ID: {$agentId}");
    }

    private function loadDeptCharter(string $deptId): string
    {
        $dir = $this->pathResolver->getPackageResourcesDir() . DIRECTORY_SEPARATOR . 'departments';
        if (is_dir($dir)) {
            foreach (scandir($dir) ?: [] as $f) {
                if ($f !== '.' && $f !== '..' && stripos($f, $deptId) !== false && str_ends_with($f, '.md')) {
                    return (string)file_get_contents($dir . DIRECTORY_SEPARATOR . $f);
                }
            }
        }
        return "# Department Charter: {$deptId}\n\nStandard departmental boundary instructions.";
    }

    /** @return array<string, mixed> */
    private function loadActiveProfile(): array
    {
        $pf = $this->pathResolver->getProjectStorageDir() . DIRECTORY_SEPARATOR . 'project-profile.json';
        if (file_exists($pf) && is_array($decoded = json_decode((string)file_get_contents($pf), true))) {
            return $decoded;
        }
        return ['project_name' => basename($this->pathResolver->getProjectRootDir()), 'technologies' => ['backend_framework' => 'generic_php', 'database_engine' => 'mysql']];
    }

    private function resolveDepartmentId(string $agentId): string
    {
        $reg = $this->pathResolver->resolveResourcePath('registry/agent-registry.json');
        if (file_exists($reg)) {
            $data = json_decode((string)file_get_contents($reg), true);
            foreach ((array)($data['agents'] ?? []) as $ag) {
                if (strcasecmp((string)($ag['id'] ?? ''), $agentId) === 0) { return (string)($ag['department_folder'] ?? 'A_leadership_governance'); }
            }
        }
        return 'dept-a';
    }
}
