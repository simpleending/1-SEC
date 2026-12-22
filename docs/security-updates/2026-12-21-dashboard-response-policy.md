# Dashboard and API response policy

> Historical release note: the local browser UI described here was retired in the v0.6.6 source. The replacement binary release is v0.6.7. See the [terminal and hosted dashboard migration guide](../dashboard-migration.md).

The local server sets `Cache-Control: no-store` before routing a request. The same rule covers the sign-in response, module and alert data, the dashboard shell and errors returned by the server. The response headers also disable content sniffing, suppress referrers and prevent framing. The dashboard does not need camera, microphone, location, screen capture or payment permissions.

The browser can load dashboard scripts, styles and API data from the engine's own origin. Serve the UI and API together if you use a reverse proxy. Keep the engine's response headers intact and disable shared caching of API responses. These controls do not provide transport encryption or replace the engine's access checks.

Run `go test ./internal/api -run 'TestDashboardResponsePolicy|TestLocalDashboard'` to check the local server with synthetic identities. After a rollout, use a test account to confirm that the final browser response for the dashboard and its data requests still carries `Cache-Control: no-store`. Inspect only the response headers. Keep authorization headers, keys and response content out of diagnostic reports.

The hosted site has a separate browser policy and deployment. A passing engine test gives no evidence about a hosted proxy or a particular browser's stored history.
