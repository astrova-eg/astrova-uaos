<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Research\Models\Gate0ClearanceResult;

/**
 * Formats structured JSON/Markdown session reports and Gate 0 telemetry payloads for EvidenceCollector.
 */
final class ResearchEvidenceAdapter
{
    /**
     * @return array<string, mixed>
     */
    public function formatGate0Details(Gate0ClearanceResult $clearance): array
    {
        return [
            'status' => $clearance->status,
            'task_id' => $clearance->taskId,
            'dossier_id' => $clearance->dossierId,
            'dossier_hash' => $clearance->dossierHash,
            'reason' => $clearance->reason,
            'violations' => $clearance->violations,
            'operational_condition' => $clearance->operationalCondition,
            'audit_details' => $clearance->auditDetails,
        ];
    }

    /**
     * @param array<int, array<string, mixed>> $events
     * @return array<string, string>
     */
    public function writeSessionReports(
        PathResolverInterface $pathResolver,
        ?string $sessionId,
        string $taskId,
        ?string $agentId,
        ?string $deptId,
        ?string $adapterId,
        string $status,
        string $cleanSummary,
        int $durationSeconds,
        array $events
    ): array {
        $dateStr = date('Ymd-His');
        $evidenceDir = $pathResolver->getProjectAuditDir() . DIRECTORY_SEPARATOR . 'sessions';
        $reportsDir = $pathResolver->getProjectReportsDir();
        foreach ([$evidenceDir, $reportsDir] as $dir) {
            if (!is_dir($dir)) {
                mkdir($dir, 0755, true);
            }
        }
        $sessionData = [
            'session_id' => $sessionId,
            'project_id' => basename($pathResolver->getProjectRootDir()),
            'task_id' => $taskId,
            'agent_id' => $agentId,
            'department_id' => $deptId,
            'adapter_id' => $adapterId,
            'status' => $status,
            'summary' => $cleanSummary,
            'duration_seconds' => $durationSeconds,
            'events_count' => count($events),
            'events' => $events,
        ];
        $jsonFile = $evidenceDir . DIRECTORY_SEPARATOR . "exec-{$dateStr}-{$taskId}.json";
        $mdFile = $reportsDir . DIRECTORY_SEPARATOR . "EXEC-{$dateStr}-{$taskId}.md";
        file_put_contents($jsonFile, (string)json_encode($sessionData, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        file_put_contents($mdFile, $this->renderMarkdown($sessionData));
        return ['json' => $jsonFile, 'md' => $mdFile];
    }

    /** @param array<string, mixed> $session */
    private function renderMarkdown(array $session): string
    {
        $md = "# Agent Execution Report: {$session['task_id']}\n\n"
            . "- **Session ID:** `{$session['session_id']}`\n"
            . "- **Project:** `{$session['project_id']}`\n"
            . "- **Agent:** `{$session['agent_id']}` (`{$session['department_id']}`)\n"
            . "- **Adapter:** `{$session['adapter_id']}`\n"
            . "- **Status:** **{$session['status']}**\n"
            . "- **Duration:** {$session['duration_seconds']}s\n\n"
            . "## Summary\n\n{$session['summary']}\n\n";

        $researchEvents = array_filter(
            $session['events'],
            static fn (array $e) => str_starts_with((string)$e['operation'], 'GATE_0_')
                || str_starts_with((string)$e['operation'], 'RESEARCH_')
        );
        if (!empty($researchEvents)) {
            $md .= "## Research & Gate 0 Governance\n\n| Operation | Decision | Target | Key Details |\n|---|---|---|---|\n";
            foreach ($researchEvents as $re) {
                $statusDetail = (string)($re['details']['status'] ?? $re['details']['reason'] ?? '');
                $md .= "| `{$re['operation']}` | `{$re['permission_decision']}` | `{$re['target_resource']}` | {$statusDetail} |\n";
            }
            $md .= "\n";
        }
        $md .= "## Execution Events (" . count($session['events']) . ")\n\n| Time | Operation | Decision | Target |\n|---|---|---|---|\n";
        foreach ($session['events'] as $evt) {
            $target = basename((string)$evt['target_resource']);
            $md .= "| {$evt['timestamp']} | `{$evt['operation']}` | `{$evt['permission_decision']}` | `{$target}` |\n";
        }
        return $md;
    }
}
