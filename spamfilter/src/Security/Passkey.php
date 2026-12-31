<?php

declare(strict_types=1);

namespace App\Security;

use App\Config\Config;
use App\Config\Database;
use App\Support\Logger;
use Cose\Algorithm\Manager;
use Cose\Algorithm\Signature\ECDSA\ES256;
use Cose\Algorithm\Signature\ECDSA\ES384;
use Cose\Algorithm\Signature\ECDSA\ES512;
use Cose\Algorithm\Signature\EdDSA\EdDSA;
use Cose\Algorithm\Signature\EdDSA\Ed25519 as EdDSAEd25519;
use Cose\Algorithm\Signature\FullySpecified\Ed25519 as FullySpecifiedEd25519;
use Cose\Algorithm\Signature\FullySpecified\ESP256;
use Cose\Algorithm\Signature\FullySpecified\ESP384;
use Cose\Algorithm\Signature\FullySpecified\ESP512;
use Cose\Algorithm\Signature\RSA\PS256;
use Cose\Algorithm\Signature\RSA\PS384;
use Cose\Algorithm\Signature\RSA\PS512;
use Cose\Algorithm\Signature\RSA\RS256;
use Cose\Algorithm\Signature\RSA\RS384;
use Cose\Algorithm\Signature\RSA\RS512;
use ParagonIE\ConstantTime\Base64UrlSafe;
use Symfony\Component\Serializer\SerializerInterface;
use Webauthn\AttestationStatement\AndroidKeyAttestationStatementSupport;
use Webauthn\AttestationStatement\AppleAttestationStatementSupport;
use Webauthn\AttestationStatement\AttestationStatementSupportManager;
use Webauthn\AttestationStatement\FidoU2FAttestationStatementSupport;
use Webauthn\AttestationStatement\PackedAttestationStatementSupport;
use Webauthn\AttestationStatement\TPMAttestationStatementSupport;
use Webauthn\AuthenticatorAssertionResponse;
use Webauthn\AuthenticatorAssertionResponseValidator;
use Webauthn\AuthenticatorAttestationResponse;
use Webauthn\AuthenticatorAttestationResponseValidator;
use Webauthn\AuthenticatorSelectionCriteria;
use Webauthn\CeremonyStep\CeremonyStepManagerFactory;
use Webauthn\CredentialRecord;
use Webauthn\Denormalizer\WebauthnSerializerFactory;
use Webauthn\PublicKeyCredential;
use Webauthn\PublicKeyCredentialCreationOptions;
use Webauthn\PublicKeyCredentialParameters;
use Webauthn\PublicKeyCredentialRequestOptions;
use Webauthn\PublicKeyCredentialRpEntity;
use Webauthn\PublicKeyCredentialUserEntity;

/**
 * Wraps WebAuthn (passkeys) for the user accounts.
 *
 * Registration and sign-in run as two-step ceremonies:
 *   1. create the options (incl. challenge) and store them in the session
 *   2. check the browser's response and store/update the credential
 */
final class Passkey
{
    private const SESSION_KEY   = '_passkey_ceremony';
    private const CHALLENGE_TTL = 300;
    private const RP_NAME       = 'Spamfilter';

    private string $rpId;
    private string $origin;
    private CeremonyStepManagerFactory $factory;
    private SerializerInterface $serializer;

    public function __construct()
    {
        [$this->origin, $this->rpId] = self::resolveOriginAndRpId();

        $algorithmManager = self::createAlgorithmManager();
        $attestationManager = new AttestationStatementSupportManager([
            new PackedAttestationStatementSupport($algorithmManager),
            new FidoU2FAttestationStatementSupport(),
            new AndroidKeyAttestationStatementSupport(),
            new AppleAttestationStatementSupport(),
            new TPMAttestationStatementSupport(),
        ]);

        $this->serializer = (new WebauthnSerializerFactory($attestationManager))->create();

        $this->factory = new CeremonyStepManagerFactory();
        $this->factory->setAllowedOrigins([$this->origin]);
        $this->factory->setAlgorithmManager($algorithmManager);
        $this->factory->setAttestationStatementSupportManager($attestationManager);
    }

    /** Checks whether the WebAuthn library can be loaded. */
    public static function isAvailable(): bool
    {
        return class_exists(PublicKeyCredentialCreationOptions::class)
            && class_exists(WebauthnSerializerFactory::class)
            && interface_exists(SerializerInterface::class);
    }

    /** Is there at least one stored passkey? */
    public static function hasCredentials(): bool
    {
        try {
            $count = Database::fetchValue(
                "SELECT COUNT(*) FROM `webauthn_credentials` WHERE `record_json` IS NOT NULL AND `record_json` <> ''"
            );
        } catch (\Throwable) {
            return false;
        }

        return (int) $count > 0;
    }

    public static function count(int $userId): int
    {
        return (int) Database::fetchValue(
            "SELECT COUNT(*) FROM `webauthn_credentials` WHERE `user_id` = ? AND `record_json` IS NOT NULL AND `record_json` <> ''",
            [$userId]
        );
    }

    /**
     * @return array<int,array<string,mixed>>
     */
    public static function listCredentials(int $userId): array
    {
        return Database::fetchAll(
            'SELECT `id`, `credential_id`, `label`, `counter`, `created_at`, `last_used_at` '
            . 'FROM `webauthn_credentials` WHERE `user_id` = ? ORDER BY `id` ASC',
            [$userId]
        );
    }

    public static function deleteCredential(int $userId, int $id): bool
    {
        $result = Database::execute('DELETE FROM `webauthn_credentials` WHERE `id` = ? AND `user_id` = ?', [$id, $userId]) > 0;
        if ($result) {
            Logger::info('log.passkey_deleted', ['id' => $id]);
        }
        return $result;
    }

    /**
     * Creates the options for passkey registration and stores the challenge in the session.
     */
    public function getCreationOptions(int $userId): PublicKeyCredentialCreationOptions
    {
        $name = (string) (Users::find($userId)['username'] ?? '');
        $options = PublicKeyCredentialCreationOptions::create(
            PublicKeyCredentialRpEntity::create(self::RP_NAME, $this->rpId),
            PublicKeyCredentialUserEntity::create($name, self::userHandle($userId), $name),
            random_bytes(32),
            [
                PublicKeyCredentialParameters::createPk(-7),   // ES256
                PublicKeyCredentialParameters::createPk(-257), // RS256
            ],
            AuthenticatorSelectionCriteria::create(null, 'preferred', 'preferred'),
            'none',
            $this->credentialDescriptors($userId),
            60000
        );

        $this->storeCeremony('creation', $options);

        return $options;
    }

    /**
     * Creates the options for passkey sign-in and stores the challenge in the session.
     */
    public function getRequestOptions(int $userId = 0): PublicKeyCredentialRequestOptions
    {
        $options = PublicKeyCredentialRequestOptions::create(
            random_bytes(32),
            $this->rpId,
            // Without a known user the device itself chooses the matching passkey.
            $userId > 0 ? $this->credentialDescriptors($userId) : [],
            'preferred',
            60000
        );

        $this->storeCeremony('request', $options);

        return $options;
    }

    /**
     * Converts the options into a JSON-capable array for the browser.
     *
     * @return array<string,mixed>
     */
    public function optionsToArray(
        PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options
    ): array {
        $data = $this->serializer->normalize($options, 'json');

        return is_array($data) ? $data : [];
    }

    /**
     * Checks the browser's registration response and stores the passkey.
     *
     * @param array<string,mixed> $credentialData
     * @return array{id:int,label:string}
     */
    public function verifyRegistration(int $userId, array $credentialData, string $label = ''): array
    {
        try {
            $options = $this->consumeCeremony('creation');
            if (!$options instanceof PublicKeyCredentialCreationOptions) {
                throw new \RuntimeException(\App\Support\Lang::t('x.invalid_registration_options', 'Invalid registration options.'));
            }

            $credential = $this->serializer->denormalize($credentialData, PublicKeyCredential::class, 'json');
            if (!$credential instanceof PublicKeyCredential || !$credential->response instanceof AuthenticatorAttestationResponse) {
                throw new \RuntimeException(\App\Support\Lang::t('x.invalid_registration_response', 'Invalid registration response.'));
            }

            $validator = AuthenticatorAttestationResponseValidator::create($this->factory->creationCeremony());
            $record = $validator->check($credential->response, $options, $this->rpId);

            if ($record->userHandle !== self::userHandle($userId)) {
                throw new \RuntimeException(\App\Support\Lang::t('x.invalid_registration_response', 'Invalid registration response.'));
            }

            $id = $this->saveCredential($userId, $record, $label);
            Logger::info('log.passkey_registered', ['id' => $id, 'label' => $label]);

            return ['id' => $id, 'label' => $this->normalizeLabel($label)];
        } catch (\Throwable $e) {
            Logger::warning('log.passkey_register_failed', ['error' => $e->getMessage()]);
            throw $e;
        }
    }

    /**
     * Checks the browser's sign-in response against the stored passkey.
     *
     * @param array<string,mixed> $credentialData
     * @return array{id:int,label:string,user_id:int}
     */
    public function verifyAssertion(array $credentialData): array
    {
        try {
            $options = $this->consumeCeremony('request');
            if (!$options instanceof PublicKeyCredentialRequestOptions) {
                throw new \RuntimeException(\App\Support\Lang::t('x.invalid_sign_in_options', 'Invalid sign-in options.'));
            }

            $credential = $this->serializer->denormalize($credentialData, PublicKeyCredential::class, 'json');
            if (!$credential instanceof PublicKeyCredential || !$credential->response instanceof AuthenticatorAssertionResponse) {
                throw new \RuntimeException(\App\Support\Lang::t('x.invalid_sign_in_response', 'Invalid sign-in response.'));
            }

            $credentialId = Base64UrlSafe::encodeUnpadded($credential->rawId);
            $row = Database::fetchOne(
                'SELECT * FROM `webauthn_credentials` WHERE `credential_id` = ?',
                [$credentialId]
            );
            if ($row === null) {
                throw new \RuntimeException(\App\Support\Lang::t('x.passkey_not_found', 'Passkey not found.'));
            }

            $record = $this->recordFromRow($row);
            if ($record === null) {
                throw new \RuntimeException(\App\Support\Lang::t('x.passkey_data_is_incomplete', 'Passkey data is incomplete.'));
            }

            $validator = AuthenticatorAssertionResponseValidator::create($this->factory->requestCeremony());
            $updated = $validator->check($record, $credential->response, $options, $this->rpId, $record->userHandle);

            $this->updateCredential((int) $row['id'], $updated);
            Logger::info('log.passkey_login_ok', ['id' => (int) $row['id']]);

            return ['id' => (int) $row['id'], 'label' => (string) $row['label'], 'user_id' => (int) $row['user_id']];
        } catch (\Throwable $e) {
            Logger::warning('log.passkey_login_failed', ['error' => $e->getMessage()]);
            throw $e;
        }
    }

    /**
     * @param array<string,mixed> $row
     */
    private function recordFromRow(array $row): ?CredentialRecord
    {
        $json = (string) ($row['record_json'] ?? '');
        if ($json === '') {
            return null;
        }

        try {
            $data = json_decode($json, true, 512, JSON_THROW_ON_ERROR);
            if (!is_array($data)) {
                return null;
            }
            $record = $this->serializer->denormalize($data, CredentialRecord::class, 'json');

            return $record instanceof CredentialRecord ? $record : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * @return array<int, \Webauthn\PublicKeyCredentialDescriptor>
     */
    private function credentialDescriptors(int $userId): array
    {
        $rows = Database::fetchAll('SELECT `credential_id`, `record_json` FROM `webauthn_credentials` WHERE `user_id` = ?', [$userId]);
        $descriptors = [];
        foreach ($rows as $row) {
            $record = $this->recordFromRow($row);
            if ($record !== null) {
                $descriptors[] = $record->getPublicKeyCredentialDescriptor();
            }
        }

        return $descriptors;
    }

    private function saveCredential(int $userId, CredentialRecord $record, string $label): int
    {
        $credentialId = Base64UrlSafe::encodeUnpadded($record->publicKeyCredentialId);
        $existing = Database::fetchValue(
            'SELECT `id` FROM `webauthn_credentials` WHERE `credential_id` = ?',
            [$credentialId]
        );
        if ($existing !== null) {
            throw new \RuntimeException(\App\Support\Lang::t('x.this_passkey_is_already_registered', 'This passkey is already registered.'));
        }

        $json = json_encode(
            $this->serializer->normalize($record, 'json'),
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );

        return Database::insert(
            'INSERT INTO `webauthn_credentials` '
            . '(`user_id`, `credential_id`, `public_key`, `counter`, `label`, `user_handle`, `record_json`, `created_at`) '
            . 'VALUES (?, ?, ?, ?, ?, ?, ?, NOW())',
            [
                $userId,
                $credentialId,
                Base64UrlSafe::encodeUnpadded($record->credentialPublicKey),
                $record->counter,
                $this->normalizeLabel($label),
                $record->userHandle,
                $json,
            ]
        );
    }

    private function updateCredential(int $id, CredentialRecord $record): void
    {
        $json = json_encode(
            $this->serializer->normalize($record, 'json'),
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
        );

        Database::execute(
            'UPDATE `webauthn_credentials` SET `counter` = ?, `record_json` = ?, `last_used_at` = NOW() WHERE `id` = ?',
            [$record->counter, $json, $id]
        );
    }

    /** The admin keeps the previous identifier, so that existing passkeys stay valid. */
    private static function userHandle(int $userId): string
    {
        return (Users::find($userId)['role'] ?? '') === 'admin' ? 'admin' : 'user-' . $userId;
    }

    private function normalizeLabel(string $label): string
    {
        $label = trim($label);
        if ($label === '') {
            return 'Passkey';
        }

        return mb_substr($label, 0, 255);
    }

    private function storeCeremony(
        string $type,
        PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions $options
    ): void {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            throw new \RuntimeException(\App\Support\Lang::t('x.no_active_session', 'No active session.'));
        }

        $_SESSION[self::SESSION_KEY] = [
            'type'    => $type,
            'options' => $this->optionsToArray($options),
            'expires' => time() + self::CHALLENGE_TTL,
        ];
    }

    private function consumeCeremony(
        string $expectedType
    ): PublicKeyCredentialCreationOptions|PublicKeyCredentialRequestOptions {
        $data = $_SESSION[self::SESSION_KEY] ?? null;
        unset($_SESSION[self::SESSION_KEY]);

        if (
            !is_array($data)
            || ($data['type'] ?? '') !== $expectedType
            || (int) ($data['expires'] ?? 0) < time()
            || !is_array($data['options'] ?? null)
        ) {
            throw new \RuntimeException(\App\Support\Lang::t('x.the_passkey_request_has_expired_please_try_a', 'The passkey request has expired. Please try again.'));
        }

        $class = $expectedType === 'creation'
            ? PublicKeyCredentialCreationOptions::class
            : PublicKeyCredentialRequestOptions::class;

        $options = $this->serializer->denormalize($data['options'], $class, 'json');
        if (!$options instanceof $class) {
            throw new \RuntimeException(\App\Support\Lang::t('x.invalid_passkey_options', 'Invalid passkey options.'));
        }

        return $options;
    }

    private static function createAlgorithmManager(): Manager
    {
        $manager = Manager::create();
        $manager->add(
            ES256::create(),
            ES384::create(),
            ES512::create(),
            RS256::create(),
            RS384::create(),
            RS512::create(),
            PS256::create(),
            PS384::create(),
            PS512::create(),
            ESP256::create(),
            ESP384::create(),
            ESP512::create()
        );

        if (EdDSA::isSupported()) {
            $manager->add(EdDSAEd25519::create(), FullySpecifiedEd25519::create());
        }

        return $manager;
    }

    /**
     * Determines origin and relying party ID from the configured base URL or the request.
     *
     * @return array{0:string,1:string}
     */
    private static function resolveOriginAndRpId(): array
    {
        $parts = parse_url(Config::baseUrl());
        if (!is_array($parts) || empty($parts['host'])) {
            $hostHeader = (string) ($_SERVER['HTTP_HOST'] ?? 'localhost');
            $https = isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== '' && $_SERVER['HTTPS'] !== 'off';
            $parts = ['scheme' => $https ? 'https' : 'http', 'host' => $hostHeader];
            if (str_contains($hostHeader, ':')) {
                [$hostOnly, $portPart] = explode(':', $hostHeader, 2);
                $parts['host'] = $hostOnly;
                if (ctype_digit($portPart)) {
                    $parts['port'] = (int) $portPart;
                }
            }
        }

        $scheme = strtolower((string) ($parts['scheme'] ?? 'https'));
        $host = strtolower((string) $parts['host']);
        $port = isset($parts['port']) ? (int) $parts['port'] : null;

        $origin = $scheme . '://' . $host . ($port !== null ? ':' . $port : '');

        return [$origin, $host];
    }
}
