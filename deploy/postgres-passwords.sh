# Runs once, when the database is created: gives the roles in use their passwords.
for role in api gateway signer alert dpi ml; do
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
\set password \`cat /run/secrets/${role}_db_password\`
\if :SHELL_ERROR
  DO \$\$ BEGIN RAISE EXCEPTION 'cannot read the password of ngfw_$role'; END \$\$;
\endif
ALTER ROLE ngfw_$role PASSWORD :'password';
SQL
done
