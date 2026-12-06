"""Isolation Forest scoring in pure Python (no scikit-learn needed).

The model is trained offline (automation/train_model.py) and saved as
config/anomaly_model.json. This module only reads that file and scores
readings, so the controller does not depend on scikit-learn or numpy.

Score: close to 1 = very unusual, 0.5 or less = normal. A reading is an
anomaly when its score is above the 'alarm_level' stored in the model file.
"""
import json
import math
import struct

FORMAT = "isolation-forest-v1"
FEATURES = ["pps", "bps", "mean_size"]
EULER = 0.5772156649
TREE_ARRAYS = ("feature", "threshold", "left", "right", "size")

def c_factor(n):
    """Average path length of an unsuccessful search in a tree of n samples."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    return 2.0 * (math.log(n - 1) + EULER) - 2.0 * (n - 1) / n


def _to_float32(value):
    """Round a number to float32, as scikit-learn does before it compares
    a reading with the split values of a tree."""
    try:
        return struct.unpack("f", struct.pack("f", value))[0]
    except OverflowError:
        return math.copysign(float("inf"), value)


def _check_tree(number, tree):
    """Raise ValueError if a tree could crash or loop forever when scored."""
    try:
        arrays = [tree[name] for name in TREE_ARRAYS]
    except (KeyError, TypeError):
        raise ValueError("tree %d: one of %s is missing"
                         % (number, ", ".join(TREE_ARRAYS)))
    count = len(arrays[0])
    if count == 0 or any(len(array) != count for array in arrays):
        raise ValueError("tree %d: the arrays are empty or have different "
                         "lengths" % number)
    for node in range(count):
        feature = tree["feature"][node]
        if feature == -1:
            continue                       # a leaf
        if feature not in range(len(FEATURES)):
            raise ValueError("tree %d, node %d: unknown feature %r"
                             % (number, node, feature))
        for side in ("left", "right"):
            child = tree[side][node]
            # A child always comes after its parent, so a loop is impossible.
            if not isinstance(child, int) or not node < child < count:
                raise ValueError("tree %d, node %d: invalid %s child %r"
                                 % (number, node, side, child))


def load_model(path):
    """Read and check a model file. Raises ValueError if it is not usable."""
    with open(path, "r", encoding="utf-8") as handle:
        doc = json.load(handle)
    if not isinstance(doc, dict):
        raise ValueError("the model file must contain a JSON object")
    if doc.get("format") != FORMAT:
        raise ValueError("unknown model format: %r" % doc.get("format"))
    if doc.get("features") != FEATURES:
        raise ValueError("the model must use the features %s" % FEATURES)
    for key in ("max_samples", "alarm_level"):
        if key not in doc:
            raise ValueError("missing field: " + key)
    if not isinstance(doc["max_samples"], int) or doc["max_samples"] < 2:
        raise ValueError("max_samples must be an integer of at least 2")
    if (not isinstance(doc["alarm_level"], (int, float))
            or isinstance(doc["alarm_level"], bool)):
        raise ValueError("alarm_level must be a number")
    if not doc.get("trees"):
        raise ValueError("the model has no trees")
    for number, tree in enumerate(doc["trees"]):
        _check_tree(number, tree)
    return doc

def score_vector(doc, x):
    """Anomaly score (0..1) of one reading x = [pps, bps, mean_size]."""
    x = [_to_float32(value) for value in x]
    total = 0.0
    for tree in doc["trees"]:
        node, depth = 0, 0
        while tree["feature"][node] != -1:
            if x[tree["feature"][node]] <= tree["threshold"][node]:
                node = tree["left"][node]
            else:
                node = tree["right"][node]
            depth += 1
        total += depth + c_factor(tree["size"][node])
    average = total / len(doc["trees"])
    return 2.0 ** (-average / c_factor(doc["max_samples"]))


def features(pps, bytes_per_s):
    """The three features of the model, from the rates the controller measures."""
    mean_size = bytes_per_s / pps if pps > 0 else 0.0
    return [pps, bytes_per_s, mean_size]


class AnomalyDetector:
    """Scores each host reading and says when a host is unusual for N windows."""

    def __init__(self, doc, windows=2):
        self.doc = doc
        self.windows = max(1, int(windows))
        self._strikes = {}

    @property
    def alarm_level(self):
        return float(self.doc["alarm_level"])

    def score(self, pps, bytes_per_s):
        return score_vector(self.doc, features(pps, bytes_per_s))

    def observe(self, key, pps, bytes_per_s):
        """Feed one reading. Returns (score, fire).

        fire is True when the score has been above the alarm level for
        'windows' readings in a row. A silent host (pps = 0) is never flagged.
        """
        if pps <= 0:
            self._strikes.pop(key, None)
            return 0.0, False
        value = self.score(pps, bytes_per_s)
        if value <= self.alarm_level:
            self._strikes.pop(key, None)
            return value, False
        strikes = self._strikes.get(key, 0) + 1
        if strikes >= self.windows:
            self._strikes.pop(key, None)
            return value, True
        self._strikes[key] = strikes
        return value, False

    def forget(self, predicate):
        for key in [k for k in self._strikes if predicate(k)]:
            del self._strikes[key]
