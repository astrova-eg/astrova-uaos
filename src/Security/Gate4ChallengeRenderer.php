<?php

declare(strict_types=1);

namespace UniversalAgentOS\Security;

use stdClass;
use UniversalAgentOS\Contracts\PathValidatorInterface;
use UniversalAgentOS\Contracts\Security\VerificationKeyProviderInterface;
use UniversalAgentOS\DTO\PathPolicyClass;
use UniversalAgentOS\Exceptions\Gate4VerificationException;
use UniversalAgentOS\Security\Canonical\CanonicalControlGuard;
use UniversalAgentOS\Security\Canonical\CanonicalJsonCodec;

/**
 * Pre-display challenge validator and signing preimage builder for external human-gate4-sign tooling.
 */
final class Gate4ChallengeRenderer
{
    public function __construct(
        private readonly Gate4PayloadValidator $payloadValidator,
        private readonly VerificationKeyProviderInterface $keyProvider,
        private readonly PathValidatorInterface $pathValidator,
        private readonly CanonicalJsonCodec $codec = new CanonicalJsonCodec()
    ) {
    }

    /**
     * Validates an exported Gate4SignChallenge BEFORE rendering any display text to the human approver.
     *
     * @return array{display: string, signing_preimage: string, challenge_sha256: string}
     */
    public function validateAndRender(string $challengeJson, string $expectedEnvironmentFp, ?int $nowUtc = null): array
    {
        $obj = $this->codec->decode($challengeJson);
        if (!$obj instanceof stdClass) {
            throw new Gate4VerificationException('Gate4SignChallenge must be a JSON object.');
        }
        $vars = get_object_vars($obj);
        if (!isset($vars['payload'], $vars['challenge_sha256']) || !$vars['payload'] instanceof stdClass || !is_string($vars['challenge_sha256'])) {
            throw new Gate4VerificationException('Gate4SignChallenge missing payload or challenge_sha256.');
        }
        $canonicalPayload = $this->codec->encode($vars['payload']);
        $computedHash = hash('sha256', $canonicalPayload);
        if (!hash_equals($computedHash, $vars['challenge_sha256'])) {
            throw new Gate4VerificationException('Challenge integrity hash mismatch (challenge_sha256).');
        }

        $pVars = get_object_vars($vars['payload']);
        $keyId = (string)($pVars['key_id'] ?? '');
        $envFp = (string)($pVars['environment_fp'] ?? '');
        if ($envFp === '' || !hash_equals($expectedEnvironmentFp, $envFp)) {
            throw new Gate4VerificationException('Challenge environment_fp mismatch.');
        }
        $this->keyProvider->getActivePublicKey($keyId);

        // Enforce time & common fields via synthetic envelope check without bypassing validator
        $dummySig = str_repeat('A', 86);
        $this->payloadValidator->decodeAndValidateEnvelope(
            $this->codec->encodeObjectMap(['payload' => $vars['payload'], 'signature_b64u' => $dummySig]),
            $nowUtc
        );
        $this->assertSafeDisplayFields($pVars);

        $lines = [
            '=== UAOS GATE 4 HUMAN AUTHORIZATION CHALLENGE ===',
            "Operation: {$pVars['operation']} | Stage: {$pVars['stage']}",
            "Run: {$pVars['run_id']} | Task: {$pVars['task_id']} | Agent: {$pVars['agent_id']}",
            "Key ID: {$keyId} | Expires UTC: {$pVars['expires_at_utc']}",
            "Scope Hash: {$computedHash}",
        ];
        return [
            'display' => implode("\n", $lines),
            'signing_preimage' => Gate4PayloadValidator::DOMAIN_PREFIX . $canonicalPayload,
            'challenge_sha256' => $computedHash,
        ];
    }

    /**
     * @param array<string, mixed> $pVars
     */
    private function assertSafeDisplayFields(array $pVars): void
    {
        $details = $pVars['operation_details'] ?? null;
        if (!$details instanceof stdClass) {
            throw new Gate4VerificationException('Invalid operation_details in challenge.');
        }
        $dVars = get_object_vars($details);
        foreach (['target_path_rel', 'source_path_rel', 'destination_path_rel'] as $pathField) {
            if (isset($dVars[$pathField]) && is_string($dVars[$pathField])) {
                CanonicalControlGuard::assertCleanText($dVars[$pathField], $pathField);
                if ($this->pathValidator->classifyPolicyTier($dVars[$pathField]) === PathPolicyClass::ABSOLUTE_DENY) {
                    throw new Gate4VerificationException("ABSOLUTE_PATH_DENIED: Cannot approve challenge targeting '{$dVars[$pathField]}'.");
                }
            }
        }
        foreach (['delete_reason', 'side_effect_summary', 'executable_canonical_path', 'cwd_canonical'] as $textField) {
            if (isset($dVars[$textField]) && is_string($dVars[$textField])) {
                CanonicalControlGuard::assertCleanText($dVars[$textField], $textField);
            }
        }
        if (isset($dVars['argv']) && is_array($dVars['argv'])) {
            CanonicalControlGuard::assertCleanStringList($dVars['argv'], 'argv');
        }
    }
}
