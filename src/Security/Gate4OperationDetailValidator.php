<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use stdClass;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\DTO\PathPolicyClass;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Security\Canonical\CanonicalControlGuard;

/**
 * Validates operation-discriminated Gate 4 operation_details schemas, invariants, and ABSOLUTE_DENY blocking.
 */
final class Gate4OperationDetailValidator
{
    public function __construct(private readonly PathValidatorInterface $pathValidator)
    {
    }

    public function validate(stdClass $payload, Gate4Request $request): void
    {
        $op = (string)$payload->operation;
        $details = get_object_vars($payload->operation_details);
        match ($op) {
            'FILE_SENSITIVE' => $this->validateFileSensitive($details),
            'FILE_SENSITIVE_DELETE' => $this->validateFileDelete($details),
            'FILE_SENSITIVE_MOVE' => $this->validateFileMove($details),
            'COMMAND_MUTATE' => $this->validateCommandMutate($details),
            'STAGE_ADVANCE' => $this->validateStageAdvance($details, $request),
            default => throw new Gate4VerificationException("Unsupported Gate 4 operation '{$op}'."),
        };
    }

    /** @param array<string, mixed> $d */
    private function validateFileSensitive(array $d): void
    {
        $this->assertExactKeys($d, ['target_path_rel', 'target_path_hash', 'payload_sha256', 'expected_base_file_hash', 'byte_length', 'write_mode']);
        $this->assertAllowedTarget($d['target_path_rel'], $d['target_path_hash'], 'target_path_rel');
        $this->assertSha256($d['payload_sha256'], 'payload_sha256');
        if (!is_int($d['byte_length']) || $d['byte_length'] < 0) {
            throw new Gate4VerificationException('FILE_SENSITIVE byte_length must be non-negative int.');
        }
        $mode = $d['write_mode'];
        $base = $d['expected_base_file_hash'];
        if ($mode === 'CREATE_NEW' && $base !== 'NEW_FILE') {
            throw new Gate4VerificationException('CREATE_NEW requires expected_base_file_hash === NEW_FILE.');
        } elseif ($mode === 'REPLACE_EXISTING') {
            $this->assertSha256($base, 'expected_base_file_hash');
        } elseif ($mode !== 'CREATE_NEW') {
            throw new Gate4VerificationException('Invalid write_mode.');
        }
    }

    /** @param array<string, mixed> $d */
    private function validateFileDelete(array $d): void
    {
        $this->assertExactKeys($d, ['target_path_rel', 'target_path_hash', 'expected_base_file_hash', 'delete_reason']);
        $this->assertAllowedTarget($d['target_path_rel'], $d['target_path_hash'], 'target_path_rel');
        $this->assertSha256($d['expected_base_file_hash'], 'expected_base_file_hash');
        if (!is_string($d['delete_reason']) || trim($d['delete_reason']) === '') {
            throw new Gate4VerificationException('FILE_SENSITIVE_DELETE requires non-empty delete_reason.');
        }
        CanonicalControlGuard::assertCleanText($d['delete_reason'], 'delete_reason');
    }

    /** @param array<string, mixed> $d */
    private function validateFileMove(array $d): void
    {
        $this->assertExactKeys($d, ['source_path_rel', 'source_path_hash', 'destination_path_rel', 'destination_path_hash', 'expected_source_hash', 'expected_dest_hash', 'overwrite_mode']);
        $this->assertAllowedTarget($d['source_path_rel'], $d['source_path_hash'], 'source_path_rel');
        $this->assertAllowedTarget($d['destination_path_rel'], $d['destination_path_hash'], 'destination_path_rel');
        $this->assertSha256($d['expected_source_hash'], 'expected_source_hash');
        $mode = $d['overwrite_mode'];
        $dest = $d['expected_dest_hash'];
        if ($mode === 'FAIL_IF_EXISTS' && $dest !== 'NEW_FILE') {
            throw new Gate4VerificationException('FAIL_IF_EXISTS requires expected_dest_hash === NEW_FILE.');
        } elseif ($mode === 'REPLACE_EXISTING') {
            $this->assertSha256($dest, 'expected_dest_hash');
        } elseif ($mode !== 'FAIL_IF_EXISTS') {
            throw new Gate4VerificationException('Invalid overwrite_mode.');
        }
    }

    /** @param array<string, mixed> $d */
    private function validateCommandMutate(array $d): void
    {
        $this->assertExactKeys($d, ['executable_canonical_path', 'executable_sha256', 'argv', 'cwd_canonical', 'cwd_hash', 'command_hash', 'side_effect_summary']);
        foreach (['executable_canonical_path', 'cwd_canonical', 'side_effect_summary'] as $f) {
            if (!is_string($d[$f]) || $d[$f] === '') {
                throw new Gate4VerificationException("COMMAND_MUTATE field '{$f}' must be non-empty string.");
            }
            CanonicalControlGuard::assertCleanText($d[$f], $f);
        }
        foreach (['executable_sha256', 'cwd_hash', 'command_hash'] as $h) {
            $this->assertSha256($d[$h], $h);
        }
        if (!is_array($d['argv']) || !array_is_list($d['argv'])) {
            throw new Gate4VerificationException('COMMAND_MUTATE argv must be a JSON array.');
        }
        CanonicalControlGuard::assertCleanStringList($d['argv'], 'argv');
    }

    /** @param array<string, mixed> $d */
    private function validateStageAdvance(array $d, Gate4Request $request): void
    {
        $this->assertExactKeys($d, ['from_stage', 'to_stage', 'prerequisite_cert_hashes', 'spec_or_plan_sha256']);
        if (!is_int($d['from_stage']) || !is_int($d['to_stage']) || $d['to_stage'] < $d['from_stage']) {
            throw new Gate4VerificationException('STAGE_ADVANCE stages invalid.');
        }
        if ($d['to_stage'] !== $request->clearedStage) {
            throw new Gate4VerificationException('STAGE_ADVANCE to_stage does not match request clearedStage.');
        }
        $this->assertSha256($d['spec_or_plan_sha256'], 'spec_or_plan_sha256');
        if (!$d['prerequisite_cert_hashes'] instanceof stdClass) {
            throw new Gate4VerificationException('prerequisite_cert_hashes must be a JSON object map.');
        }
        foreach (get_object_vars($d['prerequisite_cert_hashes']) as $k => $v) { $this->assertSha256($v, "prerequisite_cert_hashes.{$k}"); }
    }

    /** @param array<string, mixed> $d @param array<int, string> $expected */
    private function assertExactKeys(array $d, array $expected): void
    {
        if (array_diff($expected, array_keys($d)) !== [] || array_diff(array_keys($d), $expected) !== []) {
            throw new Gate4VerificationException('operation_details keys do not match exact whitelisted schema.');
        }
    }

    private function assertAllowedTarget(mixed $rel, mixed $hash, string $field): void
    {
        if (!is_string($rel) || $rel === '') { throw new Gate4VerificationException("{$field} must be non-empty string."); }
        CanonicalControlGuard::assertCleanText($rel, $field);
        $this->assertSha256($hash, $field . '_hash');
        if ($this->pathValidator->classifyPolicyTier($rel) === PathPolicyClass::ABSOLUTE_DENY) {
            throw new Gate4VerificationException("ABSOLUTE_PATH_DENIED: Gate 4 cannot authorize '{$rel}'.");
        }
        if (!hash_equals(hash('sha256', ltrim(str_replace('\\', '/', $rel), '/')), (string)$hash)) {
            throw new Gate4VerificationException("{$field} hash mismatch.");
        }
    }

    private function assertSha256(mixed $value, string $field): void
    {
        if (!is_string($value) || preg_match('/^[0-9a-f]{64}$/', $value) !== 1) { throw new Gate4VerificationException("Field '{$field}' must be 64 lowercase hex sha256."); }
    }
}
