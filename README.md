# Cloudflare salt state

Cloudflare salt module allows you to manage zones on Cloudflare from salt.

## Installation

1. Copy `cloudflare.py` into `/srv/salt/_states` or do the equivalent if you
  use a different layout for `file_roots` on Salt master.

2. Sync state cache on the minion you plan to use for managing zones:

  ```
  salt-call saltutil.sync_states
  ```

### Managing DNS records

#### Obtaining credentials

Note that you can use a dedicated account with `DNS Administrator` permissions
to manage zone records if your account is a multi-user organization.

First of all, you have to obtain the Global API Key for the account:

* https://www.cloudflare.com/a/account/my-account

Then you need to get the zone identifier (Zone ID). You can find it on the main
page of Cloudflare dashboard:

* https://www.cloudflare.com/a/overview

#### Salt changes

Write the state like this (call it `cloudflare.sls`):

```yaml
example.com:
  cloudflare.manage_zone_records:
    - zone: {{ pillar["cloudflare_zones"]["example.com"]|yaml }}
```

Then add the following to the pillar (use your credentials and records):

```yaml
cloudflare_zones:
  example.com:
    auth_email: ivan@example.com
    auth_key: auth key goes here
    zone_id: 0101deadbeefdeadbeefdeadbeefdead
    records:
      - name: ivan.exmaple.com
        content: 93.184.216.34
        proxied: true
```

Each record can have the following fields:

* `name`         - domain name (including zone)
* `content`      - value of the record
* `type`         - type of the record: `A`, `AAAA`, `SRV`, etc (`A` by default)
* `proxied`      - whether zone should be proxied (`false` by default)
* `ttl`          - TTL of the record in seconds, `1` means auto" (`1` by default)
* `salt_managed` - whether the record will be managed by Salt (`true` by default)
* `priority`     - The priority of the record. Only valid (and required) for MX records

Reference: https://api.cloudflare.com/#dns-records-for-a-zone-properties

Use salt PGP renderer if you can to encrypt the auth key:

* https://docs.saltstack.com/en/latest/ref/renderers/all/salt.renderers.gpg.html

### Managing rules and zone settings

`cloudflare.manage_zone_rules` manages the rules of ruleset phases (WAF custom rules, rate
limiting, managed rulesets, cache, redirect, origin, configuration and transform rules) and zone
settings, through the Rulesets API. It takes the same zone dict as `manage_zone_records`, so one
pillar entry can hold `records`, `rules` and `settings`:

```yaml
cloudflare:
  example.com:
    api_token: token with Zone WAF Edit and Zone Settings Edit
    zone_id: 0101deadbeefdeadbeefdeadbeefdead
    rules:
      http_request_firewall_custom:
        - description: block admin from outside the office
          action: block
          expression: (starts_with(http.request.uri.path, "/admin") and not ip.src in $office)
      http_ratelimit: []
    settings:
      ssl: strict
      min_tls_version: "1.2"
```

```yaml
example.com_rules:
  cloudflare.manage_zone_rules:
    - name: example.com
    - zone: {{ pillar["cloudflare"]["example.com"]|yaml }}
```

* Phases: `http_request_dynamic_redirect`, `http_request_transform`, `http_request_late_transform`,
  `http_config_settings`, `http_request_origin`, `http_request_firewall_custom`, `http_ratelimit`,
  `http_request_firewall_managed`, `http_request_cache_settings`, `http_response_headers_transform`,
  `http_response_compression`, `http_custom_errors`, `http_log_custom_fields`,
  `http_response_firewall_managed`.
* Setting values must have the API's type: quote `"on"`, `"off"` and `"1.2"` in YAML.
* Only what is listed is managed. A phase missing under `rules` and a setting missing under
  `settings` are never read or changed. A listed phase is replaced as a whole with one PUT, so a
  rule added in the dashboard to a managed phase is removed by the next apply. An empty list
  means "no rules in this phase".
* Rules are matched to the live ones by `description` (execute rules without one: by the managed
  ruleset id in `action_parameters.id`), so a matched rule keeps its Cloudflare id. Descriptions
  must be unique per phase; the state refuses to run otherwise.
* Rule fields are the API fields. The easiest start is an export of the live rules with the
  volatile fields (`id`, `ref`, `version`, `last_updated`) of each rule left out; ids inside
  `action_parameters` (managed ruleset, override rules) are configuration and must stay.
* `test=True` reads the zone and shows the changes per phase and setting, without writing.
* Nothing is written when the pillar has problems (unknown phase, missing or repeated
  description, missing action or expression) or when reading the zone fails.

Run the state in dry run mode:

```
salt-call state.apply cloudflare test=true
```

Then, if you are happy with the changes, apply them:

```
salt-call state.apply cloudflare
```

After a short period of time your changes should propagate across the network.

## Copyright

* Copyright 2016 Cloudflare

## License

[MIT](LICENSE)
