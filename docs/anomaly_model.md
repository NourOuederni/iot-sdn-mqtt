# Anomaly detection model

The controller blocks a host that stays above a fixed rate (100 packets/s).
A compromised sensor that publishes ten or twenty times faster than normal
(for example 30 packets/s instead of 1) stays far below that threshold, so
the rule never fires. The anomaly model closes this gap: it learns what normal
traffic looks like on this network and reports a host that no longer behaves
like it. The fixed threshold stays in place as a safety net.

## How it works

Every poll (2 s) the controller computes, for each publisher, three numbers
from the switch counters:

| Feature | Meaning |
| --- | --- |
| `pps` | packets per second |
| `bps` | bytes per second |
| `mean_size` | bytes per packet (`bps / pps`) |

An Isolation Forest, trained only on normal traffic, gives each reading a
score between 0 and 1. A score near 0.5 or below is typical, a score close to 1
is unusual. The model file stores an *alarm level*: a reading above it is
suspicious. A host is reported only after `anomaly_windows` suspicious readings
in a row, so an isolated odd reading (for example a poll that catches two
messages at once) does not raise an alert.

Training uses scikit-learn, but the controller does not: `controller/anomaly.py`
scores a reading in pure Python from `config/anomaly_model.json`, with the same
result as scikit-learn (checked by `train_model.py` and by
`tests/test_anomaly_model.py`).

## Files

| File | Role |
| --- | --- |
| `automation/make_dataset.py` | turns `logs/stats.csv` into `data/normal_traffic.csv` (`make dataset`) |
| `automation/train_model.py` | trains the model and writes `config/anomaly_model.json` (`make train`) |
| `automation/replay_model.py` | replays a recording through the detector, offline: how many alerts for 2, 3, 4 windows |
| `controller/anomaly.py` | loads the model and scores readings, no scikit-learn needed |
| `controller/iot_controller.py` | calls the detector after each poll and raises the alerts |
| `config/anomaly_model.json` | the trained model, reloaded by the controller when the file changes |

## Settings (`config/policy.json`)

| Key | Default | Meaning |
| --- | --- | --- |
| `anomaly_enabled` | `false` | switch the model on |
| `anomaly_model` | `config/anomaly_model.json` | model file |
| `anomaly_action` | `alert` | `alert` only warns, `block` also blocks the host |
| `anomaly_windows` | 4 | suspicious readings in a row before an alert |
| `anomaly_alert_interval_s` | 30 | minimum time between two alerts about the same host |

Alerts: `ANOMALY` (warning), `ANOMALY_BLOCK` (critical, `block` mode only),
`ANOMALY_MODEL_ERROR` (the model file is missing or invalid: the fixed
threshold keeps working alone). The policy and the model are reloaded without
restarting the controller. For demonstrations use `alert`.

## Retraining

"Normal" is whatever was recorded. If a legitimate sensor later publishes at
another rate, it will be flagged: retrain when normal changes.

1. `sudo make deploy`, leave the lab alone for about 10 minutes, then `exit`.
2. `make dataset` writes `data/normal_traffic.csv` from `logs/stats.csv`.
3. `make train` writes `config/anomaly_model.json` and refuses to write a model
   that would miss a flood (`--force` overrides this).
4. `python3 automation/replay_model.py --windows 2 3 4` shows the false alarms
   each number of windows would have raised on that recording.

## Measured results

Training data: 644 readings of the two sensors (322 each) recorded over 643 s,
median 1.0 packet/s and about 163 bytes per packet. Quantile 0.90, which gives
an alarm level of 0.552.

False alarms on the training recording (offline replay, `replay_model.py`):

| Consecutive windows | Readings above the alarm level | Alerts |
| --- | --- | --- |
| 2 | 65 of 644 | 4 (one every 5.4 min per host) |
| 3 | 65 of 644 | 0 |
| 4 | 65 of 644 | 0 |

Test T11 in the lab (`sudo make test`, 4 windows):

| Measurement | Value |
| --- | --- |
| ANOMALY alerts during 60 s of normal traffic | 0 |
| Slow flood (h2, about 30 messages/s): measured rate | 31 packets/s |
| Anomaly score of the slow flood | 0.791 (alarm level 0.552) |
| Detection delay of the slow flood | 6.9 s |
| Fixed threshold during the slow flood | silent (no RATE_BLOCK) |
| Full flood (1000 messages/s): detected by the fixed threshold after | 3.9 s |

A manual run with `burst h2 30 40` gave the same picture: the first ANOMALY
alert 6.0 s after the first reading that showed the flood, and none before it.
The delay is about `(windows - 1) x poll interval` (6 s for 4 windows) plus up
to one poll.

## Limits

- The model was trained on a single recording of two sensors at about
  1 packet/s. It describes this network only, and says nothing about other
  sensors or other rates.
- The replay above uses the recording the model was trained on, so it is
  optimistic. The only measurement on new traffic is T11 (60 s of normal
  traffic, one slow flood): too short to give a false alarm rate.
- With quantile 0.90, about one reading in ten scores above the alarm level
  (65 of 644 here). Only the requirement of several readings in a row keeps
  the alerts rare. With 2 windows the replay already shows false alarms.
- Above the range seen in training the score levels off: 30 packets/s and
  300 packets/s get the same score. The model tells that a host is unusual, not
  by how much. The fixed threshold still decides when to block.
- A slow flood is detected by a rate that is far from normal. An attacker that
  sends at the normal rate is not detected by this model.
- The model was not validated on a public labelled dataset (MQTT-IoT-IDS2020 or
  MQTTset). Such a dataset would only validate the method: its attacks are not
  publishing floods.
