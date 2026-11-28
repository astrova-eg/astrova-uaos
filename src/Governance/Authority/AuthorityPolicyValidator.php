<?php

declare(strict_types=1);

namespace UniversalAgentOS\Governance\Authority;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\DTO\AuthorityDecision;
use UniversalAgentOS\Exceptions\AuthorizationDeniedException;

/**
 * Single authoritative default-deny Policy Decision Point (REM-C-01).
 */
final class AuthorityPolicyValidator implements AuthorityPolicyInterface
{
    /** @var array<string, array<int, string>> */
    private const ACTION_PERMS = [
        'read_file' => ['__REGISTERED__'], 'list_files' => ['__REGISTERED__'],
        'search_files' => ['__REGISTERED__'], 'research_read' => ['__REGISTERED__'],
        'invoke_mcp' => ['__REGISTERED__'],
        'write_file' => ['write_code'], 'delete_file' => ['write_code'],
        'move_file' => ['write_code'], 'write_code' => ['write_code'],
        'author_migration' => ['author_migration', 'write_code'],
        'create_test' => ['create_test', 'write_code'], 'design_layout' => ['design_layout'],
        'profile_codebase' => ['profile_codebase'],
        'orchestrate' => ['grant_gate_clearance', 'freeze_workflow'],
        'plan_task' => ['grant_gate_clearance', 'freeze_workflow'],
        'route_handoff' => ['grant_gate_clearance', 'freeze_workflow'],
        'modify_charter' => ['modify_charter'], 'approve_adr' => ['approve_adr'],
        'resolve_conflict' => ['resolve_conflict'], 'freeze_workflow' => ['freeze_workflow'],
        'grant_gate_clearance' => ['grant_gate_clearance'], 'veto_pull_request' => ['veto_pull_request'],
        'mandate_pattern' => ['mandate_pattern'], 'enforce_encryption' => ['enforce_encryption'],
        'audit_deliverables' => ['audit_deliverables'], 'trigger_rollback' => ['trigger_rollback'],
        'verify_dod' => ['verify_dod'], 'index_adr' => ['index_adr'],
        'publish_docs' => ['publish_docs'], 'issue_closure_certificate' => ['issue_closure_certificate'],
        'execute_command' => ['write_code', 'create_test', 'audit_deliverables', 'verify_dod', 'grant_gate_clearance'],
    ];

    private const TOOL_MAP = [
        'readFile' => 'read_file', 'read_file' => 'read_file',
        'listFiles' => 'list_files', 'list_files' => 'list_files',
        'searchFiles' => 'search_files', 'search_files' => 'search_files',
        'writeFile' => 'write_file', 'write_file' => 'write_file',
        'editFile' => 'write_file', 'edit_file' => 'write_file',
        'deleteFile' => 'delete_file', 'delete_file' => 'delete_file',
        'moveFile' => 'move_file', 'move_file' => 'move_file',
        'executeShell' => 'execute_command', 'execute_command' => 'execute_command',
        'runCommand' => 'execute_command',
    ];

    private AgentRoleIndex $agentIndex;

    public function __construct(
        PathResolverInterface $pathResolver,
        private readonly AuditLogWriterInterface $auditWriter,
        ?AuthorityMatrixLoader $matrixLoader = null,
        ?AgentRoleIndex $agentIndex = null
    ) {
        $loader = $matrixLoader ?? new AuthorityMatrixLoader($pathResolver);
        $this->agentIndex = $agentIndex ?? new AgentRoleIndex($pathResolver, $loader);
    }

    public function evaluate(string $agentId, string $action, array $context, string $runId): AuthorityDecision
    {
        $agent = $this->agentIndex->findAgent($agentId);
        if ($agent === null) {
            return $this->logDecision(AuthorityDecision::deny($agentId, $action, 'UNKNOWN_AGENT_ID', "Unknown agent ID '{$agentId}' denied.", 0, $context), $runId, $context);
        }
        $reqPerms = self::ACTION_PERMS[$action] ?? null;
        if ($reqPerms === null) {
            return $this->logDecision(AuthorityDecision::deny($agentId, $action, 'UNMAPPED_ACTION', "Default-deny unmapped action '{$action}'.", $agent['tier'], $context), $runId, $context);
        }
        $ok = in_array('__REGISTERED__', $reqPerms, true) || count(array_intersect($agent['permissions'], $reqPerms)) > 0;
        $d = $ok
            ? AuthorityDecision::allow($agentId, $action, $agent['tier'], "Permitted '{$action}' for {$agentId} ({$agent['department_code']}).", $context)
            : AuthorityDecision::deny($agentId, $action, 'MISSING_PERMISSION', "Agent '{$agentId}' ({$agent['department_code']}, Tier {$agent['tier']}) lacks '{$action}'.", $agent['tier'], $context);
        return $this->logDecision($d, $runId, $context);
    }

    public function authorize(string $agentId, string $action, array $context, string $runId): AuthorityDecision
    {
        $d = $this->evaluate($agentId, $action, $context, $runId);
        return $d->allowed ? $d : throw new AuthorizationDeniedException($d->reason . " [{$d->reasonCode}]");
    }

    public function authorizeTool(string $agentId, string $toolName, string $runId): AuthorityDecision
    {
        $mapped = self::TOOL_MAP[$toolName] ?? (str_starts_with($toolName, 'mcp:') ? 'invoke_mcp' : $toolName);
        return $this->authorize($agentId, $mapped, ['tool' => $toolName], $runId);
    }

    public function authorizePath(string $agentId, string $relativePath, string $mode, string $runId): AuthorityDecision
    {
        $action = in_array(strtolower($mode), ['read', 'stat', 'list'], true) ? 'read_file'
            : (str_contains(str_replace('\\', '/', $relativePath), 'migrations/') ? 'author_migration' : 'write_file');
        return $this->authorize($agentId, $action, ['path' => $relativePath, 'mode' => $mode], $runId);
    }

    public function authorizeCommand(string $agentId, string $executable, string $runId): AuthorityDecision
    {
        return $this->authorize($agentId, 'execute_command', ['executable' => basename($executable)], $runId);
    }

    public function authorizeSkill(string $agentId, string $skillId, string $runId): AuthorityDecision
    {
        $agent = $this->agentIndex->findAgent($agentId);
        $ok = $agent !== null && in_array($skillId, $this->agentIndex->getSkillAllowlist($agentId), true);
        $d = $ok
            ? AuthorityDecision::allow($agentId, 'load_skill', $agent['tier'], "Skill '{$skillId}' allowlisted for '{$agentId}'.")
            : AuthorityDecision::deny($agentId, 'load_skill', 'SKILL_NOT_ALLOWLISTED', "Skill '{$skillId}' denied for agent '{$agentId}'.", $agent['tier'] ?? 0);
        $this->logDecision($d, $runId, ['skill_id' => $skillId]);
        return $d->allowed ? $d : throw new AuthorizationDeniedException($d->reason);
    }

    public function authorizeGateAction(string $agentId, int $gateIndex, string $runId): AuthorityDecision
    {
        if ($gateIndex >= 4) {
            return $this->authorize($agentId, 'grant_gate_clearance', ['gate_index' => $gateIndex], $runId);
        }
        $agent = $this->agentIndex->findAgent($agentId);
        $ok = $agent !== null && count(array_intersect($agent['permissions'], ['grant_gate_clearance', 'audit_deliverables', 'veto_pull_request'])) > 0;
        $d = $ok
            ? AuthorityDecision::allow($agentId, "gate_{$gateIndex}_action", $agent['tier'], "Gate {$gateIndex} review/clearance permitted for '{$agentId}'.")
            : AuthorityDecision::deny($agentId, "gate_{$gateIndex}_action", 'GATE_ACTION_DENIED', "Agent '{$agentId}' lacks Gate {$gateIndex} clearance/audit permission.", $agent['tier'] ?? 0);
        $this->logDecision($d, $runId, ['gate_index' => $gateIndex]);
        return $d->allowed ? $d : throw new AuthorizationDeniedException($d->reason);
    }

    /** @param array<string, mixed> $context */
    private function logDecision(AuthorityDecision $d, string $runId, array $context): AuthorityDecision
    {
        $this->auditWriter->appendEvent($runId, 'AUTHORITY_DECISION', [
            'agent_id' => $d->agentId, 'action' => $d->action, 'allowed' => $d->allowed,
            'reason_code' => $d->reasonCode, 'tier' => $d->authorityTier, 'context' => $context,
        ]);
        return $d;
    }
}
