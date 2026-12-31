<?php

declare(strict_types=1);

namespace App\Spam;

use App\Config\Settings;

final class LiveChecker
{
    /** After an outage there is no further waiting in the same run. */
    private static bool $unreachable = false;

    /**
     * @return array{is_malicious: bool, score: float, source: string}
     */
    public static function checkUrl(string $url): array
    {
        $key = Settings::getString('sources.urlscan.key', '');
        if (self::$unreachable) {
            return ['is_malicious' => false, 'score' => 0.0, 'source' => 'urlscan_error'];
        }
        if ($key === '') {
            return ['is_malicious' => false, 'score' => 0.0, 'source' => 'none'];
        }

        // URLScan.io API integration
        $ch = curl_init('https://urlscan.io/api/v1/search/?q=domain:' . parse_url($url, PHP_URL_HOST));
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_HTTPHEADER, ['API-Key: ' . $key]);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 3);
        curl_setopt($ch, CURLOPT_TIMEOUT, 5);

        $response = curl_exec($ch);
        $error = curl_error($ch);

        if ($response === false) {
            self::$unreachable = true;
            \App\Support\Logger::error('log.urlscan_error', ['error' => $error]);
            return ['is_malicious' => false, 'score' => 0.0, 'source' => 'urlscan_error'];
        }

        $data = json_decode((string) $response, true);
        if (isset($data['results']) && count($data['results']) > 0) {
            // Simplified logic: if the domain is marked as malicious in urlscan
            foreach ($data['results'] as $result) {
                if (($result['verdict']['malicious'] ?? false) === true) {
                    return ['is_malicious' => true, 'score' => 0.9, 'source' => 'urlscan'];
                }
            }
        }

        return ['is_malicious' => false, 'score' => 0.0, 'source' => 'urlscan'];
    }
}
