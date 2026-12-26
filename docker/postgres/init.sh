#!/bin/bash
set -e

psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    --set=auth_password="$AUTH_DB_PASSWORD" \
    --set=chat_password="$CHAT_DB_PASSWORD" \
    --set=call_password="$CALL_DB_PASSWORD" <<'EOSQL'

CREATE USER auth_user WITH PASSWORD :'auth_password';
CREATE DATABASE auth_db OWNER auth_user;

CREATE USER chat_user WITH PASSWORD :'chat_password';
CREATE DATABASE chat_db OWNER chat_user;

CREATE USER call_user WITH PASSWORD :'call_password';
CREATE DATABASE call_db OWNER call_user;

EOSQL