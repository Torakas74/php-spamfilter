#!/bin/sh
# End-to-end tests against real containers (MariaDB, Dovecot) and against SQLite,
# each with both IMAP drivers. Works on a copy without config/local.php and storage/.
#   sh tools/e2e/run.sh
# With a table prefix (affects MariaDB only): DB_PREFIX=sf_ sh tools/e2e/run.sh
# Selected test files only: TESTS="access users" sh tools/e2e/run.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
APP=$(cd "$HERE/../.." && pwd)
# A test rule of its own; RULES=/path allows checking real rules.
RULES=${RULES:-$HERE/rules}
ID=sf-e2e-$$
WORK=$(mktemp -d)

cleanup() {
    docker rm -f -v "$ID-db" "$ID-imap" >/dev/null 2>&1
    docker network rm "$ID" >/dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

docker build -q -t sf-e2e-php "$HERE" >/dev/null || exit 1
docker network create "$ID" >/dev/null || exit 1
docker run -d --name "$ID-db" --network "$ID" -e MARIADB_ROOT_PASSWORD=test -e MARIADB_DATABASE=sf mariadb:11 >/dev/null || exit 1
docker run -d --name "$ID-imap" --network "$ID" dovecot/dovecot:2.3-latest >/dev/null || exit 1

tries=0
until docker exec "$ID-db" mariadb -uroot -ptest -h127.0.0.1 -e 'SELECT 1' >/dev/null 2>&1; do
    tries=$((tries + 1)); [ $tries -gt 60 ] && { echo "Datenbank startet nicht"; exit 1; }; sleep 2
done
sleep 5

failed=0
for run in mariadb:native mariadb:pure sqlite:native sqlite:pure; do
    dbkind=${run%:*}
    driver=${run#*:}
    for test in ${TESTS:-install mail own fixes sa log users access}; do
        echo "=== $dbkind/$driver: $test"
        rm -rf "$WORK/app"
        cp -r "$APP" "$WORK/app"
        rm -rf "$WORK/app/config/local.php" "$WORK/app/storage"
        case $test in
            sa|log)
                mkdir -p "$WORK/app/storage/sa-rules/updates"
                cp "$RULES"/*.cf "$WORK/app/storage/sa-rules/updates/" || { echo "Keine Regeln unter $RULES"; exit 1; } ;;
        esac
        # SQLite creates the file and tables by itself on first access.
        if [ $dbkind = mariadb ]; then
            docker exec "$ID-db" mariadb -uroot -ptest -e 'DROP DATABASE sf; CREATE DATABASE sf'
            # The installer check creates the tables itself.
            [ $test = install ] || docker run --rm -v "$APP:/app:ro" sf-e2e-php php /app/tools/e2e/schema.php "${DB_PREFIX:-}" | docker exec -i "$ID-db" mariadb -uroot -ptest sf
        fi
        docker run --rm --user "$(id -u):$(id -g)" --network "$ID" -v "$WORK/app:/app" \
            -e ALLOW_PRIVATE_MAIL_HOSTS=1 -e DB_DRIVER=$([ $dbkind = sqlite ] && echo sqlite || echo mysql) -e DB_PREFIX="${DB_PREFIX:-}" -e DRIVER=$driver -e DNSBL=0 -e IMAP_HOST="$ID-imap" -e DB_HOST="$ID-db" -e DB_NAME=sf -e DB_USER=root -e DB_PASS=test \
            -e APP_ENCRYPTION_KEY="$(head -c32 /dev/urandom | base64)" -e APP_BASE_URL=http://127.0.0.1:8080 \
            sf-e2e-php php /app/tools/e2e/$test.php > "$WORK/out" 2>&1
        status=$?
        grep -E 'FEHL|Fatal|Warning:|Fehler:|BESTANDEN' "$WORK/out"
        [ $status -ne 0 ] && { failed=$((failed + 1)); tail -15 "$WORK/out"; }
    done
done
echo "Fehlgeschlagene Testdateien: $failed"
[ $failed -eq 0 ]
