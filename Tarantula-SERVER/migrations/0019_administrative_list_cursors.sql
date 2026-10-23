CREATE INDEX organizations_by_name_cursor
    ON tarantula.organizations (lower(name), id);

CREATE INDEX users_by_login_cursor
    ON tarantula.users (lower(username), id);

CREATE INDEX memberships_by_user_all_organizations
    ON tarantula.memberships (user_id, organization_id);
