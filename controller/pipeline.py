"""OpenFlow table numbers for the controller's pipeline, in one place.

TrustBalancerApp.TABLE_VIP / TABLE_L2 alias these, so existing references keep
working. Later modules (docs/sem_min_plan.md §8.4a: a classifier table for
microsegmentation) change the numbers here, not at every call site, and code
that reads rules back should identify them by cookie and match, never by table
number.
"""

TABLE_VIP = 0   # proxy ARP for the VIP, new-connection punts, per-connection rewrites
TABLE_L2 = 1    # forwarding (controller/forwarding.py)
