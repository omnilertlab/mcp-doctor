# mcp-doctor Verified

For MCP server authors: users install your server with their own privileges,
and security-conscious teams skip servers whose install snippet looks risky.
**mcp-doctor Verified** is a $49 one-time check + fix audit of what installing
your server does to the user's machine - the install snippet, the tool
surface, and schema drift - against published, versioned criteria.

- Criteria: <https://ledger.omnilert.tech/verified/criteria>
- Example verification page: <https://ledger.omnilert.tech/verified/mcp-doctor>
  (our own server, dogfooded: score 100)
- Checkout: <https://buy.polar.sh/polar_cl_zGPg3kagWeOzlePITYXXy1gVcHGy4N5e1MrFH41x06b>

## What you get

- Full audit against Criteria v1.0: pass bar is score >= 80 with zero
  critical/high findings (leaked secrets, tool poisoning, `curl | sh`
  installs and disabled TLS fail instantly; shell/filesystem capability is
  fine when declared and scoped)
- Private findings report with concrete, PR-ready fixes - failures stay
  private, advisory findings are public on the verification page
- One free re-audit after you fix
- On pass: a dated, revocable Verified badge (live-served SVG, so it cannot
  be faked with a static copy) linking to your verification page, plus
  12 months of drift monitoring. Renewal is $29/year; without renewal the
  badge turns grey `expired` - that expiry is what makes it mean something.

## Honest terms

The badge states an audit result on a date, monitored for drift - it is not a
guarantee that a server is "safe" or "certified", and paying never changes
the score. If the re-audit still fails, you keep the private report and fixes;
no badge and no refund (refund only if we miss the 3-business-day SLA).

## FAQ

**How do I submit?** Buy, then reply with your repo / install snippet (there
is a checkout field for it, or email hi@omnilert.tech). Audit within
3 business days.

**What if my server needs shell/filesystem access?** Capability is not a
failure. Undeclared or unscoped capability is.

**What happens on drift?** The badge turns amber and you get 14 days to
re-audit before revocation.
