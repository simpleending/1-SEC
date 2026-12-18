# 1-SEC configuration concepts

Use this reference to explain an operator's proposed configuration without
reading or changing a file. Settings and defaults vary by version. Ask for
a sanitized description, not a configuration dump or a credential.

| Area | Question for the operator's review |
| --- | --- |
| Listener and access | Which interface is needed? Who should see summaries? Keep broad API access and credentials outside the agent session. |
| Data and detection | Which permitted sources supply events? Which detections does the exact release document for those sources? Missing inputs are not protection. |
| Response settings | Is this observation only? Separate a policy preview from a response request, execution and independently verified effect. |
| Storage and recovery | Which configuration, retained state, archives and records must be kept? What evidence would demonstrate recovery? |
| Optional providers and delivery | Is there a separate need for cloud, model or notification connections? Who owns permissions, outbound data, retention and cost? |

Do not generate runnable configuration, request access, share records or
make a recommendation about live response based on incomplete evidence.
See the [skill boundary](../SKILL.md) and the [human verification sources](../SECURITY.md).
