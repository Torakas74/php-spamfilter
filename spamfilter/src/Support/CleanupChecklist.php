<?php

declare(strict_types=1);

namespace App\Support;

/**
 * Cleanup checklist: files/folders that should NOT be on the server after the
 * installation (installer, token, schema, documentation, check tools).
 *
 * Used by both the web installer (public/install.php) and the status page
 * (public/status.php), so that both check the same list.
 */
use App\Support\Lang;

final class CleanupChecklist
{
    /**
     * @return array<int,array{path:string,hint:string,must:bool}>
     *   must = true  → delete in any case (security / no longer needed)
     *   must = false → optional (documentation, example configuration, empty lock)
     */
    public static function items(): array
    {
        return [
            ['path' => 'public/install.php', 'hint' => Lang::t('installer_delete', 'Installer – be sure to delete'), 'must' => true],
            ['path' => 'config/.install.token', 'hint' => Lang::t('access_token_delete', 'Installer access token'), 'must' => true],
            ['path' => 'config/.install.lock', 'hint' => Lang::t('runtime_lock', 'Installer runtime lock (empty)'), 'must' => false],
            ['path' => 'tools/', 'hint' => Lang::t('tools_delete', 'Testing tools (development only)'), 'must' => true],
            ['path' => 'TESTPLAN.md', 'hint' => Lang::t('testplan_doc', 'Test plan (doc)'), 'must' => false],
            ['path' => 'README.md', 'hint' => Lang::t('readme_doc', 'Instructions (doc)'), 'must' => false],
            ['path' => '.env.example', 'hint' => Lang::t('example_config', 'Example configuration'), 'must' => false],
        ];
    }

    /**
     * Checks which of these are still on the server.
     *
     * @return array<int,array{path:string,hint:string,must:bool,exists:bool}>
     */
    public static function check(string $appRoot): array
    {
        $out = [];
        foreach (self::items() as $item) {
            $full = rtrim($appRoot, '/\\') . '/' . $item['path'];
            $item['exists'] = str_ends_with($item['path'], '/') ? is_dir($full) : is_file($full);
            $out[] = $item;
        }

        return $out;
    }

    /**
     * Short version for status/log: which mandatory files are still there.
     *
     * @param array<int,array{path:string,hint:string,must:bool,exists:bool}> $items
     * @return array<int,string> paths of the mandatory files still present
     */
    public static function remainingRequired(array $items): array
    {
        $out = [];
        foreach ($items as $item) {
            if ($item['must'] && $item['exists']) {
                $out[] = $item['path'];
            }
        }

        return $out;
    }

    /**
     * Checks whether a path corresponds exactly to an entry of the checklist.
     * (Only such paths may be deleted through the web interface.)
     *
     * @param array<int,array{path:string,hint:string,must:bool}> $items
     * @return array{path:string,hint:string,must:bool}|null
     */
    public static function find(array $items, string $path): ?array
    {
        foreach ($items as $item) {
            if ($item['path'] === $path) {
                return $item;
            }
        }

        return null;
    }

    /**
     * Deletes an entry of the checklist (file or folder) from $appRoot.
     *
     * Safety rules:
     *  - only paths listed exactly in items() (no free input),
     *  - no ".." segments, no absolute paths,
     *  - the target must lie inside $appRoot (realpath check),
     *  - symlinks are not followed (only the link itself is removed),
     *  - a symlink pointing out of $appRoot is never deleted recursively.
     *
     * @param array<int,array{path:string,hint:string,must:bool}> $items
     * @return array{ok:bool,message:string}
     */
    public static function delete(string $appRoot, array $items, string $path): array
    {
        $item = self::find($items, $path);
        if ($item === null) {
            return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.not_on_the_cleanup_checklist', 'Not on the cleanup checklist: %s'), $path)];
        }

        $root = realpath($appRoot);
        if ($root === false) {
            return ['ok' => false, 'message' => \App\Support\Lang::t('x.project_directory_not_found', 'Project directory not found.')];
        }
        $root = rtrim(str_replace('\\', '/', $root), '/');

        $relative = $item['path'];
        if ($relative === '' || str_contains($relative, '..') || str_starts_with($relative, '/') || str_contains($relative, '\\')) {
            return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.invalid_path', 'Invalid path: %s'), $relative)];
        }

        $isDir = str_ends_with($relative, '/');
        // Resolve the target itself (without following symlinks).
        $parent = realpath(dirname($root . '/' . rtrim($relative, '/')));
        if ($parent === false) {
            return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.already_removed', 'Already removed: %s'), $relative)];
        }
        $parent = rtrim(str_replace('\\', '/', $parent), '/');
        if ($parent !== $root && !str_starts_with($parent, $root . '/')) {
            return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.path_is_outside_the_project_directory', 'Path is outside the project directory: %s'), $relative)];
        }
        $full = $parent . '/' . basename(rtrim($relative, '/'));

        if (is_link($full)) {
            $target = realpath($full);
            if ($target !== false) {
                $target = str_replace('\\', '/', $target);
                if (!str_starts_with($target, $root . '/') && $target !== $root) {
                    return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.symbolic_link_points_outside_the_project_and', 'Symbolic link points outside the project and is not deleted: %s'), $relative)];
                }
            }
            return @unlink($full)
                ? ['ok' => true, 'message' => sprintf(\App\Support\Lang::t('x.symbolic_link_removed', 'Symbolic link removed: %s'), $relative)]
                : ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.could_not_be_deleted_permissions', 'Could not be deleted (permissions?): %s'), $relative)];
        }

        if (!file_exists($full)) {
            return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.already_removed', 'Already removed: %s'), $relative)];
        }

        if ($isDir) {
            if (!is_dir($full)) {
                return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.not_a_folder', 'Not a folder: %s'), $relative)];
            }
            $error = '';
            $ok = self::removeDirectory($full, $root, $error);
            if (!$ok) {
                return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.folder_could_not_be_deleted_completely', 'Folder could not be deleted completely: %s'), $relative) . ($error !== '' ? ' (' . $error . ')' : '')];
            }

            return ['ok' => true, 'message' => sprintf(\App\Support\Lang::t('x.folder_deleted', 'Folder deleted: %s'), $relative)];
        }

        if (!is_file($full)) {
            return ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.cannot_delete_not_a_file', 'Cannot delete (not a file): %s'), $relative)];
        }

        return @unlink($full)
            ? ['ok' => true, 'message' => sprintf(\App\Support\Lang::t('x.file_deleted', 'File deleted: %s'), $relative)]
            : ['ok' => false, 'message' => sprintf(\App\Support\Lang::t('x.could_not_be_deleted_permissions', 'Could not be deleted (permissions?): %s'), $relative)];
    }

    /** Recursive deletion of a folder inside $root. */
    private static function removeDirectory(string $dir, string $root, string &$error): bool
    {
        $entries = @scandir($dir);
        if ($entries === false) {
            $error = \App\Support\Lang::t('x.folder_not_readable', 'Folder not readable');
            return false;
        }
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $child = $dir . '/' . $entry;
            if (is_link($child)) {
                $target = realpath($child);
                if ($target !== false) {
                    $target = str_replace('\\', '/', $target);
                    if (!str_starts_with($target, $root . '/') && $target !== $root) {
                        continue; // Link leading out of the project: do not touch
                    }
                }
                @unlink($child);
                continue;
            }
            if (is_dir($child)) {
                if (!self::removeDirectory($child, $root, $error)) {
                    return false;
                }
                continue;
            }
            if (!@unlink($child)) {
                $error = sprintf(\App\Support\Lang::t('x.cannot_delete', 'cannot delete: %s'), $entry);
                return false;
            }
        }

        if (!@rmdir($dir)) {
            $error = \App\Support\Lang::t('x.folder_cannot_be_deleted', 'Folder cannot be deleted');
            return false;
        }

        return true;
    }
}
