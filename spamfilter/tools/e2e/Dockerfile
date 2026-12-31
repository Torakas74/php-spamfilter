FROM php:8.3-cli-bookworm
RUN apt-get update -qq && apt-get install -y -qq libc-client-dev libkrb5-dev >/dev/null \
 && docker-php-ext-configure imap --with-kerberos --with-imap-ssl >/dev/null \
 && docker-php-ext-install imap pdo_mysql >/dev/null
