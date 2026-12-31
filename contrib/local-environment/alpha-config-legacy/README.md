# Alpha configuration together with legacy options

Configurations for manually testing how OAuth2 Proxy combines the alpha
configuration with legacy options. See
[legacy options in alpha configuration](../../../docs/docs/configuration/alpha_config.md#legacy-options-in-alpha-configuration)
for the rules.

They are meant for an `oauth2-proxy` binary running on your machine, next to
Dex and HTTPBin from the main compose file:

```bash
docker compose -f ../docker-compose.yaml -f docker-compose.yaml up -d dex httpbin
```

This starts only Dex, at `http://dex.localtest.me:5556`, and HTTPBin, published
at `http://localhost:8080`. The proxy container is not started, as the local
binary uses its port.

Run the commands below from this directory. Log in at
`http://oauth2-proxy.localtest.me:4180` with `admin@example.com` / `password`
and open `/headers` to see the headers the upstream receives.

| Scenario | Command | Expected |
| -------- | ------- | -------- |
| Headers from legacy options | `oauth2-proxy --config legacy-headers.cfg --alpha-config legacy-headers.yaml` | Starts with a warning that the headers are configured by `pass_access_token`. The upstream receives `X-Forwarded-User`, `X-Forwarded-Email`, `X-Forwarded-Groups`, `X-Forwarded-Preferred-Username` and `X-Forwarded-Access-Token`. |
| Provider from legacy options | `oauth2-proxy --config legacy-provider.cfg --alpha-config legacy-provider.yaml` | Starts with a warning that the provider is configured by legacy options. Login works and requests the scope `openid profile email`. The upstream receives only `X-Forwarded-User` and `X-Forwarded-Email`. |
| Legacy option set by flag | `oauth2-proxy --config legacy-provider.cfg --alpha-config legacy-provider.yaml --metrics-address 0.0.0.0:9100` | As above, and metrics are served on port 9100. |
| Conflict in the config file | `oauth2-proxy --config conflict.cfg --alpha-config conflict.yaml` | Does not start: `config file option scope (alpha config defines providers)`. |
| Conflict by flag | `oauth2-proxy --config legacy-headers.cfg --alpha-config legacy-headers.yaml --http-address 127.0.0.1:4181` | Does not start: `flag --http-address (alpha config defines server)`. |
| Ignored environment variable | `OAUTH2_PROXY_CLIENT_ID=ignored oauth2-proxy --config legacy-headers.cfg --alpha-config legacy-headers.yaml` | Starts with a warning that `OAUTH2_PROXY_CLIENT_ID` is ignored. Login works with the client of the alpha config. |
| Environment variable for a missing section | `OAUTH2_PROXY_METRICS_ADDRESS=0.0.0.0:9100 oauth2-proxy --config legacy-provider.cfg --alpha-config legacy-provider.yaml` | Starts with a warning that `OAUTH2_PROXY_METRICS_ADDRESS` is ignored. Nothing listens on port 9100. |
| Cookie option by environment variable | `OAUTH2_PROXY_COOKIE_NAME=from_env oauth2-proxy --config legacy-headers.cfg --alpha-config legacy-headers.yaml` | Starts with a warning that the cookie is configured by legacy options. After the login, the session cookie is called `from_env`. |
| Unknown version | `oauth2-proxy --config legacy-headers.cfg --alpha-config unknown-version.yaml` | Does not start: `unsupported alpha config version "v1beta1"`. |

Add `--convert-config-to-alpha` to any of the commands that start to print the
alpha configuration that results from both files instead of starting the proxy.
Warnings are written to stderr, so the output can be redirected to a file.
