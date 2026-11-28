<?php

declare(strict_types=1);

namespace UniversalAgentOS\Research\Validation;

use InvalidArgumentException;
use UniversalAgentOS\Research\Contracts\SourceValidatorInterface;
use UniversalAgentOS\Research\Models\SourceAuthValidator;
use UniversalAgentOS\Research\Models\SourceDefinition;
use UniversalAgentOS\Research\Models\TimestampValidator;

/**
 * Shipped pure-PHP validator for Research source definitions (package-local schemas only).
 */
class SourceDefinitionValidator implements SourceValidatorInterface
{
    private const ALLOWED_CATEGORIES = [
        SourceDefinition::CATEGORY_KNOWLEDGE_SOURCE, SourceDefinition::CATEGORY_DISCOVERY_PROVIDER,
        SourceDefinition::CATEGORY_RETRIEVAL_MECHANISM, SourceDefinition::CATEGORY_TOOLING_MCP,
    ];
    private const ALLOWED_DOMAINS = ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'GLOBAL'];
    private const FORBIDDEN_SECRET_KEYS = ['token', 'password', 'secret', 'api_key', 'private_key', 'bearer'];

    public function __construct(mixed $schemaValidator = null)
    {
    }

    public function validateArray(array $data): array
    {
        $errors = SourceSchemaRules::validateSchema($data);

        $category = (string)($data['category_type'] ?? '');
        if (!in_array($category, self::ALLOWED_CATEGORIES, true)) {
            $errors[] = "Invalid category_type '{$category}'. Allowed: " . implode(', ', self::ALLOWED_CATEGORIES);
        }

        $domains = $data['domains'] ?? [];
        if (!is_array($domains) || $domains === []) {
            $errors[] = 'domains must be a non-empty array of valid domain letters [A-P] or GLOBAL.';
        } else {
            foreach ($domains as $d) {
                if (!is_string($d) || !in_array(strtoupper($d), self::ALLOWED_DOMAINS, true)) {
                    $errors[] = "Invalid domain identifier '{$d}'.";
                }
            }
        }

        $mechanisms = $data['access_mechanisms'] ?? [];
        if (is_array($mechanisms)) {
            $seen = [];
            foreach ($mechanisms as $idx => $mech) {
                if (!is_array($mech)) { continue; }
                $key = (string)($mech['mechanism_type'] ?? '') . '|' . (string)($mech['endpoint_url'] ?? '');
                if (isset($seen[$key])) {
                    $errors[] = "Duplicate access mechanism detected at index {$idx}.";
                }
                $seen[$key] = true;
                $this->checkFutureDate($mech['verified_at'] ?? null, "Mechanism[{$idx}].verified_at", $errors);
                if (isset($mech['auth_requirement']) && is_array($mech['auth_requirement'])) {
                    $this->assertNoSecretLeaks($mech['auth_requirement'], "access_mechanisms[{$idx}].auth_requirement", $errors);
                }
            }
        }

        $this->checkFutureDate($data['last_verified_at'] ?? null, 'Source last_verified_at', $errors);
        if (isset($data['auth_profile']) && is_array($data['auth_profile'])) {
            $this->assertNoSecretLeaks($data['auth_profile'], 'auth_profile', $errors);
        }
        return array_values(array_unique($errors));
    }

    public function validate(SourceDefinition $source): array
    {
        return $this->validateArray($source->toArray());
    }

    public function assertValid(SourceDefinition $source): void
    {
        $errors = $this->validate($source);
        if ($errors !== []) {
            throw new InvalidArgumentException("SourceDefinition '{$source->sourceId}' failed schema validation:\n- " . implode("\n- ", $errors));
        }
    }

    /** @param list<string> $errors */
    private function checkFutureDate(mixed $val, string $label, array &$errors): void
    {
        if (!is_string($val) || $val === '') { return; }
        if (!TimestampValidator::isValid($val)) {
            $errors[] = "{$label} '{$val}' is not a valid ISO-8601 calendar datetime.";
            return;
        }
        $ts = strtotime($val);
        if ($ts !== false && $ts > time() + 300) {
            $errors[] = "{$label} '{$val}' is in the future.";
        }
    }

    /** @param array<string, mixed> $authData @param list<string> $errors */
    private function assertNoSecretLeaks(array $authData, string $context, array &$errors): void
    {
        foreach (self::FORBIDDEN_SECRET_KEYS as $fk) {
            if (isset($authData[$fk])) {
                $errors[] = "{$context} contains forbidden secret field '{$fk}'.";
            }
        }
        if (isset($authData['env_var_key']) && is_string($authData['env_var_key'])) {
            try {
                SourceAuthValidator::assertValidEnvVarReference($authData['env_var_key']);
            } catch (InvalidArgumentException $e) {
                $errors[] = "{$context}: " . $e->getMessage();
            }
        }
    }
}
