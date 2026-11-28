<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Models;

use InvalidArgumentException;
use JsonSerializable;

/**
 * Authoritative 26-field research source definition entity (REM-F-03 modularized).
 */
readonly class SourceDefinition implements JsonSerializable
{
    public const STATUS_ACTIVE = 'active';
    public const STATUS_DEPRECATED = 'deprecated';
    public const STATUS_RATE_LIMITED = 'rate_limited';
    public const STATUS_UNREACHABLE = 'unreachable';
    public const STATUS_CREDENTIALS_MISSING = 'credentials_missing';
    public const VALID_STATUSES = [self::STATUS_ACTIVE, self::STATUS_DEPRECATED, self::STATUS_RATE_LIMITED, self::STATUS_UNREACHABLE, self::STATUS_CREDENTIALS_MISSING];

    public const DESIGNATION_PRIMARY = 'primary_authority';
    public const DESIGNATION_CURATED = 'curated_secondary';
    public const DESIGNATION_STATISTICAL = 'statistical_registry';
    public const DESIGNATION_AGGREGATOR = 'aggregator';
    public const DESIGNATION_PRACTITIONER = 'practitioner_commentary';

    public const CATEGORY_KNOWLEDGE_SOURCE = 'knowledge_source';
    public const CATEGORY_DISCOVERY_PROVIDER = 'discovery_provider';
    public const CATEGORY_RETRIEVAL_MECHANISM = 'retrieval_mechanism';
    public const CATEGORY_TOOLING_MCP = 'tooling_mcp';

    /** @param array<string, mixed> $owner @param array<int, string> $domains @param array<int, string> $subdomains @param array<int, string> $supportedLanguages @param array<int, string> $supportedFormats @param array<int, array<string, mixed>> $accessMechanisms @param array<string, mixed> $authProfile @param array<string, mixed> $licensing @param array<string, mixed> $rateLimits @param array<string, mixed> $freshnessPolicy @param array<string, mixed> $verificationProfile @param array<string, mixed> $independenceProfile @param array<string, mixed> $applicabilityProfile @param array<string, mixed> $provenanceRules @param array<int, string> $fallbackSourceIds */
    public function __construct(
        public string $sourceId,
        public string $officialName,
        public string $description,
        public array $owner,
        public string $canonicalUrl,
        public array $domains,
        public array $subdomains,
        public int $authorityTier,
        public string $sourceDesignation = self::DESIGNATION_PRIMARY,
        public string $categoryType = self::CATEGORY_KNOWLEDGE_SOURCE,
        public array $supportedLanguages = ['en'],
        public array $supportedFormats = ['application/json', 'text/html'],
        public array $accessMechanisms = [],
        public array $authProfile = ['requires_auth' => false, 'auth_type' => 'none'],
        public string $costTier = 'free_public',
        public array $licensing = ['license_type' => 'Open Data', 'reuse_permitted' => true, 'attribution_required' => false],
        public array $rateLimits = ['requests_per_minute' => 60, 'burst_limit' => 10],
        public array $freshnessPolicy = ['max_cache_ttl_hours' => 168, 'revalidation_trigger' => 'weekly_168h'],
        public string $status = self::STATUS_ACTIVE,
        public string $lastVerifiedAt = '',
        public string $classificationEvidence = '',
        public array $verificationProfile = [],
        public array $independenceProfile = [],
        public array $applicabilityProfile = [],
        public array $provenanceRules = ['retains_upstream_url' => true, 'retains_publisher_identity' => true, 'hashes_raw_payload' => true],
        public array $fallbackSourceIds = []
    ) {
        if (trim($this->sourceId) === '') { throw new InvalidArgumentException('sourceId cannot be empty.'); }
        if (trim($this->officialName) === '') { throw new InvalidArgumentException('officialName cannot be empty.'); }
        if (trim($this->canonicalUrl) === '') { throw new InvalidArgumentException('canonicalUrl cannot be empty.'); }
        if ($this->authorityTier < 1 || $this->authorityTier > 6) {
            throw new InvalidArgumentException("authorityTier must be between 1 and 6, got: {$this->authorityTier}");
        }
        if (!in_array($this->status, self::VALID_STATUSES, true)) {
            throw new InvalidArgumentException("Invalid source status '{$this->status}'. Allowed: " . implode(', ', self::VALID_STATUSES));
        }
        if ($this->lastVerifiedAt !== '') { TimestampValidator::assertValid($this->lastVerifiedAt, 'lastVerifiedAt'); }
        SourceAuthValidator::validateProfile($this->authProfile);
    }

    public static function assertValidEnvVarReference(string $envKey): void
    {
        SourceAuthValidator::assertValidEnvVarReference($envKey);
    }

    public function isAuthoritative(): bool { return $this->authorityTier <= 2; }
    public function isAvailable(): bool { return $this->status === self::STATUS_ACTIVE; }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        $sanitizedAuth = ['requires_auth' => $this->authProfile['requires_auth'] ?? false, 'auth_type' => $this->authProfile['auth_type'] ?? 'none'];
        if (($this->authProfile['requires_auth'] ?? false) === true && isset($this->authProfile['env_var_key'])) {
            $sanitizedAuth['env_var_key'] = (string)$this->authProfile['env_var_key'];
        }
        return [
            'source_id' => $this->sourceId, 'official_name' => $this->officialName, 'description' => $this->description,
            'owner' => $this->owner, 'canonical_url' => $this->canonicalUrl, 'domains' => $this->domains,
            'subdomains' => $this->subdomains, 'authority_tier' => $this->authorityTier,
            'source_designation' => $this->sourceDesignation, 'category_type' => $this->categoryType,
            'supported_languages' => $this->supportedLanguages, 'supported_formats' => $this->supportedFormats,
            'access_mechanisms' => $this->accessMechanisms, 'auth_profile' => $sanitizedAuth,
            'cost_tier' => $this->costTier, 'licensing' => $this->licensing, 'rate_limits' => $this->rateLimits,
            'freshness_policy' => $this->freshnessPolicy, 'status' => $this->status, 'last_verified_at' => $this->lastVerifiedAt,
            'classification_evidence' => $this->classificationEvidence, 'verification_profile' => $this->verificationProfile,
            'independence_profile' => $this->independenceProfile, 'applicability_profile' => $this->applicabilityProfile,
            'provenance_rules' => $this->provenanceRules, 'fallback_source_ids' => $this->fallbackSourceIds,
        ];
    }

    /** @param array<string, mixed> $data */
    public static function fromArray(array $data): self
    {
        foreach (['source_id', 'official_name', 'canonical_url'] as $req) {
            if (!isset($data[$req]) || !is_string($data[$req])) {
                throw new InvalidArgumentException("Missing or invalid '{$req}' in SourceDefinition data.");
            }
        }
        return new self(
            sourceId: (string)$data['source_id'], officialName: (string)$data['official_name'], description: (string)($data['description'] ?? ''),
            owner: (array)($data['owner'] ?? []), canonicalUrl: (string)$data['canonical_url'],
            domains: (array)($data['domains'] ?? []), subdomains: (array)($data['subdomains'] ?? []),
            authorityTier: (int)($data['authority_tier'] ?? 1), sourceDesignation: (string)($data['source_designation'] ?? self::DESIGNATION_PRIMARY),
            categoryType: (string)($data['category_type'] ?? self::CATEGORY_KNOWLEDGE_SOURCE),
            supportedLanguages: (array)($data['supported_languages'] ?? ['en']),
            supportedFormats: (array)($data['supported_formats'] ?? ['application/json', 'text/html']),
            accessMechanisms: (array)($data['access_mechanisms'] ?? []),
            authProfile: (array)($data['auth_profile'] ?? ['requires_auth' => false, 'auth_type' => 'none']),
            costTier: (string)($data['cost_tier'] ?? 'free_public'),
            licensing: (array)($data['licensing'] ?? ['license_type' => 'Open Data', 'reuse_permitted' => true, 'attribution_required' => false]),
            rateLimits: (array)($data['rate_limits'] ?? ['requests_per_minute' => 60, 'burst_limit' => 10]),
            freshnessPolicy: (array)($data['freshness_policy'] ?? ['max_cache_ttl_hours' => 168, 'revalidation_trigger' => 'weekly_168h']),
            status: (string)($data['status'] ?? self::STATUS_ACTIVE), lastVerifiedAt: (string)($data['last_verified_at'] ?? ''),
            classificationEvidence: (string)($data['classification_evidence'] ?? ''), verificationProfile: (array)($data['verification_profile'] ?? []),
            independenceProfile: (array)($data['independence_profile'] ?? []), applicabilityProfile: (array)($data['applicability_profile'] ?? []),
            provenanceRules: (array)($data['provenance_rules'] ?? ['retains_upstream_url' => true, 'retains_publisher_identity' => true, 'hashes_raw_payload' => true]),
            fallbackSourceIds: (array)($data['fallback_source_ids'] ?? [])
        );
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array { return $this->toArray(); }
    /** @return array<string, mixed> */
    public function __debugInfo(): array { return $this->toArray(); }
}
