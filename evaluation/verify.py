"""Recompute the published binary classification metrics from aggregate counts."""

import json
from pathlib import Path


def metrics(matrix: list[list[int]]) -> tuple[float, float]:
    (tn, fp), (fn, tp) = matrix
    counts = (tn, fp, fn, tp)
    if any(type(n) is not int or n < 0 for n in counts) or sum(counts) == 0:
        raise ValueError("Expected non-negative integer counts and a nonempty sample")
    accuracy = (tn + tp) / sum(counts)
    f1s = [2 * n / (2 * n + fp + fn) if 2 * n + fp + fn else 0 for n in (tn, tp)]
    return accuracy, sum(f1s) / 2


def verify(report: dict) -> None:
    dataset = report["dataset"]
    if report["labels"] != ["clean", "attack"] or not report["detectors"]:
        raise ValueError("Missing detector results or unexpected class order")
    for name, result in report["detectors"].items():
        matrix = result["confusion_matrix"]
        if sum(matrix[1]) != dataset["n_attack"] or sum(map(sum, matrix)) != dataset["n_samples"]:
            raise ValueError(f"{name}: inconsistent sample size")
        accuracy, macro_f1 = metrics(matrix)
        if (round(accuracy, 4), round(macro_f1, 4)) != (result["accuracy"], result["f1_macro"]):
            raise ValueError(f"{name}: reported metrics do not match counts")
        print(f"{name:46} accuracy={accuracy:.2%}  macro-F1={macro_f1:.2%}")


if __name__ == "__main__":
    verify(json.loads(Path(__file__).with_name("results.json").read_text(encoding="utf-8")))
