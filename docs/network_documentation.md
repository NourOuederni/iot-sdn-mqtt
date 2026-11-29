# Network documentation

Generated automatically by `automation/gen_doc.py` on 2026-11-21 at 18:52:47. Do not edit by hand: change the files in `config/` and regenerate.

## Topology

```
controller 127.0.0.1:6653 (OpenFlow 1.3)
  |
  +-- s1
  |     +-- h1  10.0.0.1  (sensor)
  |     +-- h2  10.0.0.2  (sensor)
  |     +-- h5  10.0.0.5  (attacker)
  |
  +-- s2
  |     +-- h3  10.0.0.3  (broker)
  |     +-- h4  10.0.0.4  (subscriber)
link s1 <-> s2 (10 Mbit/s, 5ms)
```

## Hosts

| Host | IP address | MAC address | Switch | Role | MQTT account | Topic | May reach the broker |
| --- | --- | --- | --- | --- | --- | --- | --- |
| h1 | 10.0.0.1 | 00:00:00:00:00:01 | s1 | sensor | sensor1 | iot/room1/temperature | yes |
| h2 | 10.0.0.2 | 00:00:00:00:00:02 | s1 | sensor | sensor2 | iot/room1/humidity | yes |
| h3 | 10.0.0.3 | 00:00:00:00:00:03 | s2 | broker | - | - | is the broker |
| h4 | 10.0.0.4 | 00:00:00:00:00:04 | s2 | subscriber | dashboard | iot/# | yes |
| h5 | 10.0.0.5 | 00:00:00:00:00:05 | s1 | attacker | - | - | no |

## Links between switches

| From | To | Bandwidth | Delay |
| --- | --- | --- | --- |
| s1 | s2 | 10 Mbit/s | 5ms |

## Access policy (network level)

| Setting | Value |
| --- | --- |
| Broker address | 10.0.0.3 |
| MQTT ports | 1883, 8883 |
| Whitelist | 10.0.0.1, 10.0.0.2, 10.0.0.4 |
| Ping to the broker allowed | yes |
| Counter polling interval | 2 s |
| Rate threshold | 100 packets/s or 50000 bytes/s |
| Windows above the threshold before blocking | 2 |
| Block duration | 30 s |
| Hosts exempt from rate blocking | 10.0.0.4 |

## Flow rules installed by the controller

| Priority | Cookie | Rule | Matches | Action |
| --- | --- | --- | --- | --- |
| 300 | 0x20 | rate block | a host that exceeded the rate threshold, to the broker | drop |
| 200 | 0x10 | ACL deny (source) | a host that is not whitelisted, to the broker | drop |
| 100 | 0x1 | MQTT allow | a whitelisted host to the broker, TCP on an MQTT port | forward |
| 100 | 0x2 | ICMP allow | a whitelisted host to the broker, ping | forward |
| 90 | 0x10 | ACL deny (service) | a whitelisted host to the broker, any other service | drop |
| 10 | 0x3 | other traffic | IPv4 traffic that is not addressed to the broker | forward |
| 0 | 0x0 | table miss | anything not matched above | send to the controller |

## Access policy (MQTT level)

Port 1883, anonymous access refused.

| Account | Rights |
| --- | --- |
| sensor1 | topic write iot/room1/temperature |
| sensor2 | topic write iot/room1/humidity |
| sensor3 | topic write iot/room2/temperature |
| dashboard | topic read iot/# |
