"""Fit and export a data-only forest using the first benign course capture."""

import argparse
import gzip
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory

import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest

from mininids.anomaly import FEATURES, WINDOW_SECONDS, score
from mininids.capture import PcapReader
from mininids.engine import Engine
from mininids.output import Outputs
from tools.course_dataset import sha256


def correction(count):
    if count <= 2:
        return max(0, count - 1)
    return 2 * (math.log(count - 1) + np.euler_gamma - (count - 1) / count)


def export_node(tree, index=0, depth=0):
    left, right = tree.children_left[index], tree.children_right[index]
    if left == right:
        return depth + correction(int(tree.n_node_samples[index]))
    return [
        int(tree.feature[index]),
        float(tree.threshold[index]),
        export_node(tree, left, depth + 1),
        export_node(tree, right, depth + 1),
    ]


def protocol_cutoffs(protocols, scores, split_index, quantile):
    """Use the more conservative tail across the two benign periods."""
    cutoffs = {}
    for protocol in sorted(set(protocols)):
        mask = np.array(protocols) == protocol
        fit = scores[:split_index][mask[:split_index]]
        calibration = scores[split_index:][mask[split_index:]]
        if min(len(fit), len(calibration)) >= 256:
            cutoffs[protocol] = max(
                float(np.quantile(group, quantile, method="higher")) for group in (fit, calibration)
            )
    return cutoffs


def train(path):
    rows = []

    def collect(window):
        rows.append((window.start, window.protocol, window.features()))

    with TemporaryDirectory() as directory, path.open("rb") as stream:
        outputs = Outputs(directory)
        try:
            engine = Engine(outputs, on_window=collect)
            for record in PcapReader(stream):
                engine.process(record)
            engine.finish()
        finally:
            outputs.close()
    if engine.windows.late or engine.windows.overflow or not rows:
        raise ValueError("Incomplete training capture")
    start, end = rows[0][0], rows[-1][0] + WINDOW_SECONDS
    split = start + (end - start) * 7 // 10
    fit = [values for time, _, values in rows if time < split]
    calibration = [values for time, _, values in rows if time >= split]
    if len(fit) < 256 or not calibration:
        raise ValueError("Insufficient independent windows to train and calibrate")
    forest = IsolationForest(n_estimators=100, random_state=42, max_samples=256).fit(fit)
    model = {
        "version": 2,
        "features": FEATURES,
        "window_seconds": WINDOW_SECONDS,
        "training_sha256": sha256(path),
        "sklearn": sklearn.__version__,
        "fit_windows": len(fit),
        "calibration_windows": len(calibration),
        "calibration_start": min(time for time, _, _ in rows if time >= split),
        "quantile": 0.999,
        "trees": [export_node(tree.tree_) for tree in forest.estimators_],
        "normalizer": len(forest.estimators_) * correction(forest.max_samples_),
    }
    reference = -forest.score_samples(calibration)
    scores = [score(model, row) for row in calibration]
    np.testing.assert_allclose(scores, reference, rtol=1e-12)
    model["threshold"] = float(np.quantile(scores, model["quantile"], method="higher"))
    model["protocol_thresholds"] = protocol_cutoffs(
        [protocol for _, protocol, _ in rows],
        np.concatenate((np.array([score(model, row) for row in fit]), scores)),
        len(fit),
        model["quantile"],
    )
    return model


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    model = train(args.pcap)
    raw = json.dumps(model, separators=(",", ":"), allow_nan=False).encode()
    with args.out.open("xb") as stream:
        stream.write(gzip.compress(raw, mtime=0))
    print({k: v for k, v in model.items() if k != "trees"})


if __name__ == "__main__":
    main()
