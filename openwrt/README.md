# OpenWrt integration gate

There is deliberately no installable kmod yet. The probe returns
`-EOPNOTSUPP` from init; packaging it as a working driver would break setup.

Before adding a package, build against the **configured kernel build tree**
for the intended firmware, including its Module.symvers, architecture, compiler
and patches. A LuCI-only SDK or a version string is insufficient. Inspect
symbol trimming and actual export availability. Keep this an optional backend:
if capability checks fail **before** installing a ruleset, retain the existing
weighted nftables rules. Do not switch backends mid-flow or flush conntrack.

A future implementation needs a rule-scoped API (including namespace, egress,
IPv4, protocol, prevalidated ranges and explicit reservations), atomic policy
replacement and safe teardown. A custom nft expression would also need a
userspace rule encoder. Do not intercept unrelated postrouting traffic.
