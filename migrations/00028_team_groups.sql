-- +goose Up
-- Team membership from directories (spec §5.7, PR 3): LDAP group DNs and
-- OIDC/GitHub group values written '<provider slug>:<value>'. Synced
-- members land in team_members with source 'ldap' or 'oidc:<slug>'.
ALTER TABLE teams
    ADD COLUMN ldap_groups TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN oidc_groups TEXT[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE teams DROP COLUMN oidc_groups, DROP COLUMN ldap_groups;
