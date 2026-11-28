<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security\Gateway;

use UniversalAgentOS\Contracts\AuditLogWriterInterface;
use UniversalAgentOS\Contracts\AuthorityPolicyInterface;
use UniversalAgentOS\Contracts\Gate4VerifierInterface;
use UniversalAgentOS\Contracts\PathResolverInterface;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\Contracts\PreWriteContentGuardInterface;
use UniversalAgentOS\DTO\PathPolicyClass;
use UniversalAgentOS\Exceptions\GovernanceViolationException;
use UniversalAgentOS\Security\Gate4Request;
use UniversalAgentOS\Security\Gate4Response;

/**
 * Handles file read, write, delete, and move execution after ABSOLUTE_DENY, Authority, PreWrite, Gate4, and S1-S4 TOCTOU checks.
 */
final class FileToolHandler
{
    public function __construct(
        private readonly PathResolverInterface $pathResolver,
        private readonly PathValidatorInterface $pathValidator,
        private readonly AuthorityPolicyInterface $authorityPolicy,
        private readonly PreWriteContentGuardInterface $preWriteGuard,
        private readonly Gate4VerifierInterface $gate4Verifier,
        private readonly ToctouCommitGuard $toctouGuard,
        private readonly AuditLogWriterInterface $auditWriter
    ) {
    }

    public function readFile(string $path, int $offset, ?int $limit, string $agentId, string $runId): string
    {
        $canonical = $this->pathValidator->validatePath($path, true);
        if ($this->pathValidator->classifyPolicyTier($canonical) === PathPolicyClass::ABSOLUTE_DENY) {
            throw new GovernanceViolationException("ABSOLUTE_PATH_DENIED: Read rejected on '{$path}'.");
        }
        $rel = $this->toRelative($canonical);
        $this->authorityPolicy->authorizePath($agentId, $rel, 'read', $runId);
        $content = file_get_contents($canonical);
        if (!is_string($content)) {
            throw new GovernanceViolationException("Failed reading file: {$path}");
        }
        $this->auditWriter->appendEvent($runId, 'FILE_READ', ['agent_id' => $agentId, 'path' => $rel, 'bytes' => strlen($content)]);
        return ($offset > 0 || $limit !== null) ? substr($content, $offset, $limit ?? strlen($content)) : $content;
    }

    /** @return array<string, mixed> */
    public function writeFile(string $path, string $content, ?string $gate4Token, ?string $taskId, string $agentId, string $runId): array
    {
        $canonical = $this->pathValidator->validatePath($path, false);
        $tier = $this->pathValidator->classifyPolicyTier($canonical);
        if ($tier === PathPolicyClass::ABSOLUTE_DENY) {
            throw new GovernanceViolationException("ABSOLUTE_PATH_DENIED: Write rejected on '{$path}'.");
        }
        $rel = $this->toRelative($canonical);
        $this->authorityPolicy->authorizePath($agentId, $rel, 'write', $runId);
        $this->preWriteGuard->assertSafeContent($rel, $content);

        $gate4 = $this->verifyGate4IfRequired($canonical, $tier, 'FILE_SENSITIVE', $gate4Token, $taskId ?? $runId);
        $mode = file_exists($canonical) ? 'REPLACE_EXISTING' : 'CREATE_NEW';
        $res = $this->toctouGuard->commitWrite($canonical, $rel, $content, $gate4, null, $mode, $runId);
        return ['path' => $canonical, 'bytes_written' => $res['bytes'], 'sha256' => $res['sha256'], 'mechanism' => $res['mechanism'], 'status' => 'WRITTEN'];
    }

    /** @return array<string, mixed> */
    public function deleteFile(string $path, ?string $gate4Token, string $agentId, string $runId): array
    {
        $canonical = $this->pathValidator->validatePath($path, true);
        $tier = $this->pathValidator->classifyPolicyTier($canonical);
        if ($tier === PathPolicyClass::ABSOLUTE_DENY) {
            throw new GovernanceViolationException("ABSOLUTE_PATH_DENIED: Delete rejected on '{$path}'.");
        }
        $rel = $this->toRelative($canonical);
        $this->authorityPolicy->authorizeTool($agentId, 'deleteFile', $runId);
        $gate4 = $this->verifyGate4IfRequired($canonical, $tier, 'FILE_SENSITIVE_DELETE', $gate4Token, $runId);
        $res = $this->toctouGuard->commitDelete($canonical, $rel, $gate4, $runId);
        return ['path' => $canonical, 'quarantine_path' => $res['quarantine_path'], 'status' => 'QUARANTINED'];
    }

    /** @return array<string, mixed> */
    public function moveFile(string $srcPath, string $dstPath, ?string $gate4Token, string $agentId, string $runId): array
    {
        $srcCan = $this->pathValidator->validatePath($srcPath, true);
        $dstCan = $this->pathValidator->validatePath($dstPath, false);
        $srcTier = $this->pathValidator->classifyPolicyTier($srcCan);
        $dstTier = $this->pathValidator->classifyPolicyTier($dstCan);
        if ($srcTier === PathPolicyClass::ABSOLUTE_DENY || $dstTier === PathPolicyClass::ABSOLUTE_DENY) {
            throw new GovernanceViolationException("ABSOLUTE_PATH_DENIED: Move rejected involving protected target.");
        }
        $srcRel = $this->toRelative($srcCan);
        $dstRel = $this->toRelative($dstCan);
        $this->authorityPolicy->authorizeTool($agentId, 'moveFile', $runId);
        $effectiveTier = ($srcTier === PathPolicyClass::GATE4_FILE_SENSITIVE || $dstTier === PathPolicyClass::GATE4_FILE_SENSITIVE)
            ? PathPolicyClass::GATE4_FILE_SENSITIVE : PathPolicyClass::WORKSPACE_WRITABLE;
        $gate4 = $this->verifyGate4IfRequired($dstCan, $effectiveTier, 'FILE_SENSITIVE_MOVE', $gate4Token, $runId, [$srcCan, $dstCan]);
        $res = $this->toctouGuard->commitMove($srcCan, $srcRel, $dstCan, $dstRel, $gate4, $runId);
        return ['source' => $srcCan, 'destination' => $dstCan, 'sha256' => $res['sha256'], 'status' => 'MOVED'];
    }

    /** @param array<int, string>|null $artifacts */
    private function verifyGate4IfRequired(string $canonical, string $tier, string $op, ?string $token, string $taskId, ?array $artifacts = null): ?Gate4Response
    {
        $needsToken = $tier === PathPolicyClass::GATE4_FILE_SENSITIVE || $op !== 'FILE_SENSITIVE';
        if (!$needsToken && ($token === null || trim($token) === '')) {
            return null;
        }
        if ($token === null || trim($token) === '') {
            throw new GovernanceViolationException("Sensitive operation '{$op}' requires Gate 4 clearance token.");
        }
        $req = new Gate4Request(basename($this->pathResolver->getProjectRootDir()), $this->pathResolver->getProjectRootDir(), $taskId, 10, 10, $op, $artifacts ?? [$canonical]);
        return $this->gate4Verifier->verifyToken($token, $req);
    }

    private function toRelative(string $canonical): string
    {
        $root = rtrim(str_replace('\\', '/', $this->pathResolver->getProjectRootDir()), '/');
        return ltrim(substr(str_replace('\\', '/', $canonical), strlen($root)), '/');
    }
}
