<?php

declare(strict_types=1);

namespace App\Support;

use App\Config\Database;

/**
 * Figures from the processing log: what was detected, what had to be corrected
 * and which signals were involved.
 */
final class Statistics
{
    /**
     * @return array{checked:int,spam:int,wrong_spam:int,missed:int,top:array<string,int>,wrong:array<string,int>}
     */
    public static function collect(int $days, int $mailboxId = 0, ?array $within = null): array
    {
        $since = date('Y-m-d H:i:s', time() - $days * 86400);
        $where = '`created_at` >= ?' . ($mailboxId > 0 ? ' AND `mailbox_id` = ?' : '');
        $params = $mailboxId > 0 ? [$since, $mailboxId] : [$since];
        if ($within !== null) {
            $where .= ' AND `mailbox_id` IN (' . implode(',', array_map('intval', $within) ?: [0]) . ')';
        }

        $result = ['checked' => 0, 'spam' => 0, 'wrong_spam' => 0, 'missed' => 0, 'top' => [], 'wrong' => []];
        $released = [];
        $detected = [];
        $rows = Database::fetchAll('SELECT `mailbox_id`, `mail_key`, `action`, `detail` FROM `spam_log` WHERE ' . $where, $params);
        foreach ($rows as $row) {
            $key = $row['mailbox_id'] . ':' . $row['mail_key'];
            if (in_array($row['action'], ['moved', 'marked', 'observed', 'deleted', 'trial'], true)) {
                $result['checked']++;
                $result['spam']++;
                $detected[$key] = self::signals((string) $row['detail']);
            } elseif ($row['action'] === 'kept') {
                $result['checked']++;
            } elseif ($row['action'] === 'released') {
                $released[$key] = true;
            }
        }
        foreach ($detected as $key => $signals) {
            foreach ($signals as $signal) {
                $result['top'][$signal] = ($result['top'][$signal] ?? 0) + 1;
                if (isset($released[$key])) {
                    $result['wrong'][$signal] = ($result['wrong'][$signal] ?? 0) + 1;
                }
            }
        }
        arsort($result['top']);
        arsort($result['wrong']);
        $result['top'] = array_slice($result['top'], 0, 10, true);
        $result['wrong'] = array_slice($result['wrong'], 0, 10, true);
        $result['wrong_spam'] = count(array_intersect_key($detected, $released));
        $result['missed'] = (int) Database::fetchValue("SELECT COUNT(*) FROM `training_log` WHERE `label` = 'spam' AND " . $where, $params);

        return $result;
    }

    /**
     * SpamAssassin rules individually, otherwise the kind of method.
     *
     * @return array<int,string>
     */
    public static function signals(string $detail): array
    {
        $data = json_decode($detail, true);
        if (!is_array($data)) {
            return [];
        }
        $signals = array_keys((array) ($data['sa_rules'] ?? []));
        foreach ((array) ($data['reasons'] ?? []) as $reason) {
            $source = (string) ($reason['source'] ?? '');
            if ($source === 'heuristik') {
                $signals[] = (string) ($reason['label'] ?? '');
            } elseif ($source !== '' && $source !== 'sa') {
                $signals[] = $source;
            }
        }

        return array_values(array_unique(array_filter(array_map('strval', $signals))));
    }
}
