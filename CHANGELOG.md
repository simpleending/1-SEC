# Changelog

## v0.6.8

- Plain `1sec up` now protects without setup. It watches programs and sign-ins and, with administrator rights, blocks an internet address that guesses passwords. `1sec up --watch-only` only warns.
- `1sec agent` gives an AI assistant safe instructions, and `1sec enforce undo ADDRESS` removes a block.
- Alerts and events survive a restart or a crash, and many checks report fewer false alarms and more attacks.

Reader status distinguishes quiet inputs from missing evidence. Disputed observations and advisories are handled conservatively, explanations cite current sources, and partial module startups roll back. [Release notes, upgrade checks and limits](docs/security-updates/2026-12-23-v0.6.8.md).

## v0.6.7

- The free terminal dashboard now shows enrolled inventory, vendor evidence and explicit, role-bound review controls. Missing, incomplete or stale evidence is not a clean bill of health.
- The embedded local browser at `/ui/` is retired. The free CLI and paid hosted fleet dashboard are the two official dashboards; custom local clients retain the authenticated engine APIs.
- Optional AI explanations use only six public advisory facts, require an explicitly accepted configured destination, and do not modify findings or systems.

[Release notes and upgrade checks](docs/security-updates/2026-12-23-v0.6.7.md) · [Dashboard migration](docs/dashboard-migration.md)

**Packaging:** the [v0.6.6 source tag](https://github.com/simpleending/1-sec/tree/v0.6.6) did not produce release archives. v0.6.7 preserves that tag and corrects a package documentation comment; no inventory runtime behavior changed between those two source versions.

## Earlier releases

[0.6.5 release notes](docs/security-updates/2026-12-22-v0.6.5.md) · [Published releases](https://github.com/simpleending/1-sec/releases)
