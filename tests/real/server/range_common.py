"""What the trials of range blocks on the three systems share."""
from lib import check, note, send

# In 192.0.2.0/24, with both ends, and next to it.
INSIDE = ("192.0.2.0", "192.0.2.7", "192.0.2.100", "192.0.2.254")
OUTSIDE = ("192.0.1.255", "192.0.3.0")
ALLOWED, MANAGED, PROXY = "198.18.5.9", "198.18.6.9", "198.18.7.9"


def settings(dry_run=False, widen=0):
    wide = f"  ipv4_block_range: {{prefix: 24, min_addresses: {widen}}}\n" if widen else ""
    return f"""bus:
  data_dir: "./data/nats"
management_access:
  allowed_sources: ["{MANAGED}"]
  allowed_operators: ["someone@example.com"]
collectors:
  enabled: false
enforcement:
  enabled: true
  dry_run: {str(dry_run).lower()}
  preset: lax  # observes only, so the blocks below are the only ones
  global_allow_list: ["{ALLOWED}"]
  isolate: {{allowed: true, management: ["{PROXY}"]}}
  block_list: {{enabled: true}}
{wide}  policies:
    auth_fortress:
      enabled: true
      min_severity: HIGH
      cooldown_seconds: 1
      max_actions_per_min: 50
      actions:
        - action: block_ip
          min_severity: HIGH
          params: {{duration: "1h"}}
"""


def refusals(engine, rules, more):
    """Ranges that could cut off the owner. None of them may leave a rule."""
    for target, words in [("192.0.2.5/24", "write 192.0.2.0/24"), ("192.0.0.0/15", "too wide"), ("127.0.0.0/16", "127.0.0.0/8"),
                          ("224.0.0.0/24", "224.0.0.0/3"), ("169.254.7.0/24", "169.254.0.0/16"), ("198.18.5.0/24", "an allow list"),
                          ("198.18.6.0/24", "management addresses"), ("198.18.7.0/24", "management addresses"), ("2001:db8::/32", "only IPv4 ranges"), *more]:
        done = engine.cli("enforce", "block", target, ok=False)
        text = " ".join((done.stdout + done.stderr).split())
        note(text)
        check(f"range refused {target}", done.returncode != 0 and words in text and not rules(), f"exit {done.returncode}, rules {rules()}: {text}")


def guess(key, address):
    for _ in range(15):
        send(key, "auth_failure", "wrong password", {"username": "rtguess", "method": "password"}, source_ip=address)
