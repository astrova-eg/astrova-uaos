<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Validation;

use UniversalAgentOS\Research\Models\TimestampValidator;

/**
 * Pure-PHP structural and provenance rules for Research source definitions (package-local schemas only).
 */
final class SourceSchemaRules
{
    private const REQUIRED_FIELDS = [
        'source_id', 'official_name', 'description', 'owner', 'canonical_url', 'domains',
        'subdomains', 'authority_tier', 'source_designation', 'category_type', 'supported_languages',
        'supported_formats', 'access_mechanisms', 'auth_profile', 'cost_tier', 'licensing',
        'rate_limits', 'freshness_policy', 'status', 'last_verified_at', 'classification_evidence',
        'verification_profile', 'independence_profile', 'applicability_profile', 'provenance_rules', 'fallback_source_ids',
    ];
    private const ALLOWED_STATUSES = ['untested', 'docs_verified', 'endpoint_verified', 'connectivity_tested', 'fully_tested'];

    /** @param array<string, mixed> $data @return list<string> */
    public static function validateSchema(array $data): array
    {
        $errors = [];
        foreach (self::REQUIRED_FIELDS as $f) {
            if (!array_key_exists($f, $data)) {
                $errors[] = "Missing required top-level property: '{$f}'";
            }
        }
        if ($errors !== []) {
            return $errors;
        }
        if (!preg_match('/^src-[a-z0-9\-]+$/', (string)$data['source_id'])) {
            $errors[] = "Invalid source_id format: '{$data['source_id']}'";
        }
        if (!preg_match('/^https:\/\/[a-zA-Z0-9.-]+(?:\/.*)?$/', (string)$data['canonical_url'])) {
            $errors[] = "canonical_url must be a remote HTTPS URL: '{$data['canonical_url']}'";
        }
        if (!is_int($data['authority_tier']) || $data['authority_tier'] < 1 || $data['authority_tier'] > 6) {
            $errors[] = 'authority_tier must be an integer between 1 and 6';
        }
        $sourceTime = TimestampValidator::isValid((string)($data['last_verified_at'] ?? '')) ? strtotime((string)$data['last_verified_at']) : false;
        if ($sourceTime === false) {
            $errors[] = "source last_verified_at must be valid ISO 8601 datetime: '" . (string)($data['last_verified_at'] ?? '') . "'";
        }
        self::validateAuthNode($data['auth_profile'], $errors);
        self::validateMechanisms($data['access_mechanisms'], $sourceTime !== false ? $sourceTime : null, $errors);
        self::validateVerificationProfile($data['verification_profile'] ?? null, (array)$data['access_mechanisms'], $errors);
        return $errors;
    }

    /** @param list<string> $errors */
    private static function validateAuthNode(mixed $auth, array &$errors): void
    {
        if (!is_array($auth) || !isset($auth['requires_auth'], $auth['auth_type'])) {
            $errors[] = 'auth_profile must define requires_auth and auth_type';
        } elseif ($auth['requires_auth'] === true) {
            if ($auth['auth_type'] === 'none') {
                $errors[] = "auth_profile requires_auth=true forbids auth_type='none'";
            }
            if (empty($auth['env_var_key']) || !preg_match('/^[A-Z0-9_]+$/', (string)$auth['env_var_key'])) {
                $errors[] = 'auth_profile requires valid env_var_key when requires_auth=true';
            }
        } elseif ($auth['requires_auth'] === false) {
            if ($auth['auth_type'] !== 'none' || isset($auth['env_var_key'])) {
                $errors[] = "auth_profile requires_auth=false forces auth_type='none' and forbids env_var_key";
            }
        }
    }

    /** @param list<string> $errors */
    private static function validateMechanisms(mixed $mechs, ?int $sourceTime, array &$errors): void
    {
        if (!is_array($mechs) || count($mechs) < 1) {
            $errors[] = 'access_mechanisms must be a non-empty array';
            return;
        }
        foreach ($mechs as $idx => $m) {
            if (!is_array($m)) {
                $errors[] = "access_mechanisms[{$idx}] must be an object";
                continue;
            }
            foreach (['mechanism_type', 'endpoint_url', 'is_active', 'verification_status', 'evidence_reference', 'verified_at'] as $rf) {
                if (!isset($m[$rf])) {
                    $errors[] = "access_mechanisms[{$idx}] missing required property '{$rf}'";
                }
            }
            if (isset($m['verification_status']) && !in_array($m['verification_status'], self::ALLOWED_STATUSES, true)) {
                $errors[] = "access_mechanisms[{$idx}] has invalid verification_status '{$m['verification_status']}'";
            }
            if (isset($m['evidence_reference']) && (!is_string($m['evidence_reference']) || strlen(trim($m['evidence_reference'])) < 5)) {
                $errors[] = "access_mechanisms[{$idx}] evidence_reference must be at least 5 chars";
            }
            $mTime = TimestampValidator::isValid((string)($m['verified_at'] ?? '')) ? strtotime((string)$m['verified_at']) : false;
            if ($mTime === false) {
                $errors[] = "access_mechanisms[{$idx}] verified_at must be valid ISO 8601 datetime: '" . (string)($m['verified_at'] ?? '') . "'";
            } elseif ($sourceTime !== null && $mTime > $sourceTime) {
                $errors[] = "access_mechanisms[{$idx}] verified_at is more recent than source last_verified_at";
            }
            $ar = $m['auth_requirement'] ?? null;
            if ($ar !== null) {
                if (!is_array($ar) || !isset($ar['requires_auth'])) {
                    $errors[] = "access_mechanisms[{$idx}].auth_requirement must contain requires_auth";
                } elseif ($ar['requires_auth'] === false && (($ar['auth_type'] ?? 'none') !== 'none' || isset($ar['env_var_key']))) {
                    $errors[] = "access_mechanisms[{$idx}].auth_requirement requires_auth=false forbids env_var_key and non-none auth_type";
                } elseif ($ar['requires_auth'] === true && ($ar['auth_type'] ?? 'none') === 'none') {
                    $errors[] = "access_mechanisms[{$idx}].auth_requirement requires_auth=true forbids auth_type='none'";
                }
            }
        }
    }

    /** @param array<int, mixed> $mechs @param list<string> $errors */
    private static function validateVerificationProfile(mixed $vp, array $mechs, array &$errors): void
    {
        if (!is_array($vp)) {
            return;
        }
        if (($vp['auth_tested'] ?? false) === true && ($vp['connectivity_tested'] ?? false) !== true) {
            $errors[] = 'verification_profile: auth_tested=true contradicts connectivity_tested=false';
        }
        if (($vp['connectivity_tested'] ?? false) === true && ($vp['endpoint_verified'] ?? false) !== true) {
            $errors[] = 'verification_profile: connectivity_tested=true contradicts endpoint_verified=false';
        }
        foreach ($mechs as $idx => $m) {
            $st = is_array($m) ? ($m['verification_status'] ?? '') : '';
            if (in_array($st, ['connectivity_tested', 'fully_tested'], true) && ($vp['connectivity_tested'] ?? false) !== true) {
                $errors[] = "access_mechanisms[{$idx}] claims '{$st}' but verification_profile.connectivity_tested is false";
            }
            if ($st === 'fully_tested' && ($vp['endpoint_verified'] ?? false) !== true) {
                $errors[] = "access_mechanisms[{$idx}] claims 'fully_tested' but verification_profile.endpoint_verified is false";
            }
        }
    }
}
