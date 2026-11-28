<?php

declare(strict_types=1);

namespace UniversalAgentOS\Persistence;

use PDO;
use UniversalAgentOS\Contracts\TaskRunRepositoryInterface;
use UniversalAgentOS\DTO\CapabilitySet;
use UniversalAgentOS\DTO\GateCertificate;
use UniversalAgentOS\DTO\HandoffGrant;
use UniversalAgentOS\DTO\LlmResponse;
use UniversalAgentOS\DTO\TaskRunRecord;
use UniversalAgentOS\DTO\VerificationCategory;
use UniversalAgentOS\DTO\VerificationRunResult;
use UniversalAgentOS\Exceptions\PersistenceException;

/**
 * Unified SQLite v2 persistence repository backing uaos.sqlite (REM-F-03).
 */
final class SqliteTaskRunRepository implements TaskRunRepositoryInterface
{
    public function __construct(private readonly PDO $pdo) {}

    public function saveRun(TaskRunRecord $r): void
    {
        $now = gmdate('Y-m-d\TH:i:s\Z');
        $sql = 'INSERT OR REPLACE INTO uaos_task_runs (run_id,task_id,agent_id,status,stage,audit_confirmation_state,parent_run_id,started_at_utc,updated_at_utc,completed_at_utc,summary,metadata_json) VALUES (:r,:t,:a,:s,:st,:ac,:pr,:sa,:ua,:ca,:sum,:meta)';
        $this->pdo->prepare($sql)->execute([':r' => $r->runId, ':t' => $r->taskId, ':a' => $r->agentId, ':s' => $r->status, ':st' => $r->stage, ':ac' => $r->auditConfirmationState, ':pr' => $r->parentRunId, ':sa' => $r->startedAtUtc !== '' ? $r->startedAtUtc : $now, ':ua' => $r->updatedAtUtc !== '' ? $r->updatedAtUtc : $now, ':ca' => $r->completedAtUtc, ':sum' => $r->summary, ':meta' => json_encode($r->metadata, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)]);
    }

    public function findRun(string $runId): ?TaskRunRecord
    {
        $st = $this->pdo->prepare('SELECT * FROM uaos_task_runs WHERE run_id = :id');
        $st->execute([':id' => $runId]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $this->hydrateRun($row) : null;
    }

    public function findLatestRunByTaskId(string $taskId): ?TaskRunRecord
    {
        $st = $this->pdo->prepare('SELECT * FROM uaos_task_runs WHERE task_id = :t ORDER BY rowid DESC LIMIT 1');
        $st->execute([':t' => $taskId]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $this->hydrateRun($row) : null;
    }

    public function transitionRunStatus(string $runId, string $expectedCurrentStatus, string $nextStatus, ?int $stage = null, ?string $summary = null): void
    {
        $st = $this->pdo->prepare('UPDATE uaos_task_runs SET status = :next, updated_at_utc = :now, stage = COALESCE(:stage, stage), summary = COALESCE(:sum, summary) WHERE run_id = :id AND status = :exp');
        $st->execute([':next' => $nextStatus, ':now' => gmdate('Y-m-d\TH:i:s\Z'), ':stage' => $stage, ':sum' => $summary, ':id' => $runId, ':exp' => $expectedCurrentStatus]);
        if ($st->rowCount() !== 1) {
            throw new PersistenceException("Invalid run state transition on '{$runId}': expected status '{$expectedCurrentStatus}'.");
        }
    }

    public function findRunsByStatus(string $status): array
    {
        $st = $this->pdo->prepare('SELECT * FROM uaos_task_runs WHERE status = :s ORDER BY rowid ASC');
        $st->execute([':s' => $status]);
        return array_map(fn (array $r): TaskRunRecord => $this->hydrateRun($r), $st->fetchAll(PDO::FETCH_ASSOC));
    }

    public function saveGateCertificate(GateCertificate $c): void
    {
        $sql = 'INSERT OR REPLACE INTO uaos_gate_certificates (certificate_id,run_id,gate_index,decision,cert_hash_sha256,issued_at_utc,prereq_hashes_json,authorizer_id,details_json,failure_code) VALUES (:id,:r,:g,:d,:h,:ts,:p,:au,:det,:fc)';
        $this->pdo->prepare($sql)->execute([':id' => $c->certificateId, ':r' => $c->runId, ':g' => $c->gateIndex, ':d' => $c->decision, ':h' => $c->certHashSha256, ':ts' => $c->issuedAtUtc, ':p' => json_encode($c->prerequisiteCertHashes, JSON_THROW_ON_ERROR), ':au' => $c->authorizerId, ':det' => json_encode($c->details, JSON_THROW_ON_ERROR), ':fc' => $c->failureCode]);
    }

    public function findLatestPassedGateCertificate(string $runId, int $gateIndex): ?GateCertificate
    {
        $st = $this->pdo->prepare('SELECT * FROM uaos_gate_certificates WHERE run_id = :r AND gate_index = :g AND decision = "PASS" ORDER BY rowid DESC LIMIT 1');
        $st->execute([':r' => $runId, ':g' => $gateIndex]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $this->hydrateCert($row) : null;
    }

    public function listGateCertificates(string $runId): array
    {
        $st = $this->pdo->prepare('SELECT * FROM uaos_gate_certificates WHERE run_id = :r ORDER BY rowid ASC');
        $st->execute([':r' => $runId]);
        return array_map(fn (array $r): GateCertificate => $this->hydrateCert($r), $st->fetchAll(PDO::FETCH_ASSOC));
    }

    public function saveHandoff(HandoffGrant $g): void
    {
        $caps = ['maxAuthorityTier' => $g->effectiveCapabilities->maxAuthorityTier, 'actions' => $g->effectiveCapabilities->actions, 'writablePrefixes' => $g->effectiveCapabilities->writablePrefixes, 'allowedMcpServers' => $g->effectiveCapabilities->allowedMcpServers, 'canIssueGateActions' => $g->effectiveCapabilities->canIssueGateActions];
        $this->pdo->prepare('INSERT OR REPLACE INTO uaos_handoffs (handoff_id,root_run_id,parent_run_id,child_run_id,source_agent_id,target_agent_id,capabilities_json,hop_depth,issued_at_utc,status) VALUES (:id,:rr,:pr,:cr,:sa,:ta,:cj,:hd,:ts,:st)')
            ->execute([':id' => $g->handoffId, ':rr' => $g->rootRunId, ':pr' => $g->parentRunId, ':cr' => $g->childRunId, ':sa' => $g->sourceAgentId, ':ta' => $g->targetAgentId, ':cj' => json_encode($caps, JSON_THROW_ON_ERROR), ':hd' => $g->hopDepth, ':ts' => $g->issuedAtUtc, ':st' => $g->status]);
    }

    public function listHandoffLineage(string $rootRunId): array
    {
        $st = $this->pdo->prepare('SELECT * FROM uaos_handoffs WHERE root_run_id = :r ORDER BY hop_depth ASC, rowid ASC');
        $st->execute([':r' => $rootRunId]);
        return array_map(static function (array $r): HandoffGrant {
            $c = json_decode((string)$r['capabilities_json'], true) ?: [];
            $cap = new CapabilitySet((int)($c['maxAuthorityTier'] ?? 0), (array)($c['actions'] ?? []), (array)($c['writablePrefixes'] ?? []), (array)($c['allowedMcpServers'] ?? []), (bool)($c['canIssueGateActions'] ?? false));
            return new HandoffGrant((string)$r['handoff_id'], (string)$r['root_run_id'], (string)$r['parent_run_id'], (string)$r['child_run_id'], (string)$r['source_agent_id'], (string)$r['target_agent_id'], $cap, (int)$r['hop_depth'], (string)$r['issued_at_utc'], (string)$r['status']);
        }, $st->fetchAll(PDO::FETCH_ASSOC));
    }

    public function saveVerificationResult(VerificationRunResult $v): void { $this->pdo->prepare('INSERT OR REPLACE INTO uaos_verification_runs (verification_id,run_id,category,status,passed_count,failed_count,skipped_count,exit_code,stdout_sha256,redacted_snippet,duration_ms,executed_at_utc,reason_code) VALUES (:id,:r,:c,:s,:p,:f,:sk,:ec,:sha,:sn,:dm,:ts,:rc)')->execute([':id' => $v->verificationId, ':r' => $v->runId, ':c' => $v->category->value, ':s' => $v->status, ':p' => $v->passedCount, ':f' => $v->failedCount, ':sk' => $v->skippedCount, ':ec' => $v->exitCode, ':sha' => $v->stdoutSha256, ':sn' => $v->redactedSnippet, ':dm' => $v->durationMs, ':ts' => $v->executedAtUtc, ':rc' => $v->reasonCode]); }

    public function findVerificationResults(string $runId): array { $st = $this->pdo->prepare('SELECT * FROM uaos_verification_runs WHERE run_id = :r ORDER BY rowid ASC'); $st->execute([':r' => $runId]); return array_map(static fn (array $r): VerificationRunResult => new VerificationRunResult((string)$r['verification_id'], (string)$r['run_id'], VerificationCategory::from((string)$r['category']), (string)$r['status'], (int)$r['passed_count'], (int)$r['failed_count'], (int)$r['skipped_count'], (int)$r['exit_code'], (string)$r['stdout_sha256'], (string)$r['redacted_snippet'], (int)$r['duration_ms'], (string)$r['executed_at_utc'], $r['reason_code']), $st->fetchAll(PDO::FETCH_ASSOC)); }

    public function recordLlmUsage(string $runId, string $sessionId, LlmResponse $resp): void { $this->pdo->prepare('INSERT INTO uaos_llm_usage (usage_id,run_id,session_id,day_utc,driver,model_id,prompt_tokens,completion_tokens,cost_microusd,recorded_at_utc) VALUES (:id,:r,:s,:d,:dr,:m,:pt,:ct,:c,:ts)')->execute([':id' => 'llm-' . bin2hex(random_bytes(8)), ':r' => $runId, ':s' => $sessionId, ':d' => gmdate('Y-m-d'), ':dr' => $resp->driver, ':m' => $resp->modelId, ':pt' => $resp->inputTokens, ':ct' => $resp->outputTokens, ':c' => $resp->costMicroUsd, ':ts' => gmdate('Y-m-d\TH:i:s\Z')]); }

    public function getSessionLlmUsage(string $sessionId): array { $st = $this->pdo->prepare('SELECT COUNT(*) AS reqs, COALESCE(SUM(prompt_tokens),0) AS it, COALESCE(SUM(completion_tokens),0) AS ot, COALESCE(SUM(cost_microusd),0) AS cm FROM uaos_llm_usage WHERE session_id = :s'); $st->execute([':s' => $sessionId]); $row = $st->fetch(PDO::FETCH_ASSOC) ?: []; return ['requests' => (int)($row['reqs'] ?? 0), 'input_tokens' => (int)($row['it'] ?? 0), 'output_tokens' => (int)($row['ot'] ?? 0), 'cost_microusd' => (int)($row['cm'] ?? 0)]; }

    public function getDailyProjectCostMicroUsd(string $dayUtc): int { $st = $this->pdo->prepare('SELECT COALESCE(SUM(cost_microusd),0) FROM uaos_llm_usage WHERE day_utc = :d'); $st->execute([':d' => $dayUtc]); return (int)$st->fetchColumn(); }

    public function setSystemFlag(string $key, string $value): void { $this->pdo->prepare('INSERT OR REPLACE INTO uaos_system_flags (flag_key,flag_value,updated_at_utc) VALUES (:k,:v,:t)')->execute([':k' => $key, ':v' => $value, ':t' => gmdate('Y-m-d\TH:i:s\Z')]); }

    public function getSystemFlag(string $key): ?string { $st = $this->pdo->prepare('SELECT flag_value FROM uaos_system_flags WHERE flag_key = :k'); $st->execute([':k' => $key]); $val = $st->fetchColumn(); return $val !== false ? (string)$val : null; }

    private function hydrateRun(array $r): TaskRunRecord { return new TaskRunRecord((string)$r['run_id'], (string)$r['task_id'], (string)$r['agent_id'], (string)$r['status'], (int)$r['stage'], (string)$r['audit_confirmation_state'], $r['parent_run_id'], (string)$r['started_at_utc'], (string)$r['updated_at_utc'], $r['completed_at_utc'], $r['summary'], json_decode((string)$r['metadata_json'], true) ?: []); }

    private function hydrateCert(array $r): GateCertificate { return new GateCertificate((string)$r['certificate_id'], (string)$r['run_id'], (int)$r['gate_index'], (string)$r['decision'], (string)$r['cert_hash_sha256'], (string)$r['issued_at_utc'], json_decode((string)$r['prereq_hashes_json'], true) ?: [], $r['authorizer_id'], json_decode((string)$r['details_json'], true) ?: [], $r['failure_code']); }
}
