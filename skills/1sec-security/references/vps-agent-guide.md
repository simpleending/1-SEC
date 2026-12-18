# Text-only 1-SEC VPS preflight

1. Ask the operator for the intended host platform, architecture, exact
   published release and the security outcome they want. Do not inspect
   the host or assume access.
2. Confirm what documented telemetry the detector would need and what
   gaps should remain unverified. Plan an observation-only review first.
3. List the existing configuration, private state, logs and evidence the
   operator needs to preserve in a separate change or recovery plan.
4. Point the operator to the [official release verification references](../SECURITY.md).
   Return the preview in text; do not download or install anything, change
   services or policy, authorize responses, or remove files or records.

The wrapper does not delegate permissions to an agent running on the VPS.
A healthy process or a reported response is not proof of protection.
