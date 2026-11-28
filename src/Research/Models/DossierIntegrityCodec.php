<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Models;

use InvalidArgumentException;
use RuntimeException;
use UniversalAgentOS\Research\Intelligence\VersionIntelligenceEngine;

/**
 * Canonicalizes ResearchDossier payloads, SHA-256 seals, and reproducibility manifests (REM-D-01).
 */
final class DossierIntegrityCodec
{
    public const PSL_RULES_DIGEST_SALT = 'uaos-psl-rdei-v1';

    /** @param array<string, mixed> $payload */
    public static function computeHash(array $payload): string
    {
        $canonical = CanonicalPayloadSorter::canonicalize($payload);
        try {
            $json = json_encode($canonical, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new RuntimeException("ResearchDossier hash computation failed: {$e->getMessage()}", 0, $e);
        }
        return hash('sha256', $json);
    }

    /**
     * @param array<string, mixed> $inputs
     * @return array<string, string>
     */
    public static function buildReproducibilityManifest(array $inputs = [], string $policyVersion = TrustPolicyConfiguration::DEFAULT_POLICY_VERSION): array
    {
        $canonicalInputs = CanonicalPayloadSorter::canonicalize($inputs);
        $inputsDigest = hash('sha256', (string)json_encode($canonicalInputs, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
        return [
            'policy_version' => $policyVersion,
            'policy_calibration_status' => TrustPolicyConfiguration::POLICY_CALIBRATION_STATUS,
            'psl_snapshot_version_sha256' => hash('sha256', self::PSL_RULES_DIGEST_SALT),
            'idna_standard_version' => 'UTS #46',
            'semver_parser_version' => VersionIntelligenceEngine::SEMVER_PARSER_VERSION,
            'inputs_digest_sha256' => $inputsDigest,
        ];
    }

    /** @param array<int, mixed> $rawClaims @return array<int, ExtractedClaim> */
    public static function hydrateClaims(array $rawClaims): array
    {
        $claims = [];
        foreach ($rawClaims as $idx => $claimData) {
            if ($claimData instanceof ExtractedClaim) {
                $claims[] = $claimData;
            } elseif (is_array($claimData)) {
                $claims[] = ExtractedClaim::fromArray($claimData);
            } else {
                throw new InvalidArgumentException("Invalid claim at index {$idx} in ResearchDossier.");
            }
        }
        return $claims;
    }
}
