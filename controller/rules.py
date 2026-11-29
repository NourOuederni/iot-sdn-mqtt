"""Names, cookies and priorities of the flow rules (pure Python).

Kept apart from the controller so the documentation generator can import it
without the SDN framework.
"""
# A cookie labels every rule with the reason it exists. The monitor uses it
# to tell MQTT traffic from the rest, and the controller to delete one family.
COOKIE_MQTT = 0x1
COOKIE_ICMP = 0x2
COOKIE_OTHER = 0x3
COOKIE_ACL_DENY = 0x10
COOKIE_RATE_BLOCK = 0x20
COOKIE_NAMES = {
    COOKIE_MQTT: "mqtt",
    COOKIE_ICMP: "icmp",
    COOKIE_OTHER: "other",
    COOKIE_ACL_DENY: "acl_deny",
    COOKIE_RATE_BLOCK: "rate_block",
}
COOKIE_MASK_ALL = 0xFFFFFFFFFFFFFFFF

PRIO_TABLE_MISS = 0
PRIO_OTHER = 10
PRIO_DENY_SERVICE = 90
PRIO_ALLOW = 100
PRIO_DENY_SOURCE = 200
PRIO_RATE_BLOCK = 300

IDLE_ALLOW = 60
IDLE_OTHER = 30

# (priority, cookie, name, what it matches, action) - highest priority first.
RULE_TABLE = [
    (PRIO_RATE_BLOCK, COOKIE_RATE_BLOCK, "rate block",
     "a host that exceeded the rate threshold, to the broker", "drop"),
    (PRIO_DENY_SOURCE, COOKIE_ACL_DENY, "ACL deny (source)",
     "a host that is not whitelisted, to the broker", "drop"),
    (PRIO_ALLOW, COOKIE_MQTT, "MQTT allow",
     "a whitelisted host to the broker, TCP on an MQTT port", "forward"),
    (PRIO_ALLOW, COOKIE_ICMP, "ICMP allow",
     "a whitelisted host to the broker, ping", "forward"),
    (PRIO_DENY_SERVICE, COOKIE_ACL_DENY, "ACL deny (service)",
     "a whitelisted host to the broker, any other service", "drop"),
    (PRIO_OTHER, COOKIE_OTHER, "other traffic",
     "IPv4 traffic that is not addressed to the broker", "forward"),
    (PRIO_TABLE_MISS, 0, "table miss",
     "anything not matched above", "send to the controller"),
]
