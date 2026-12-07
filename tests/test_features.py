"""Feature extraction: the same definitions as the week 9 notebook."""
import numpy as np
from conftest import typing
from features import FEATURES, WINDOW, events_to_frame, window_features


def test_bad_events_are_dropped():
    ev = [{"h": "L", "d": 0, "u": 100}, {"h": "X", "d": 1, "u": 2}, {"h": "R", "d": 5, "u": 4},
          {"h": "L", "d": 0, "u": 5000}, {"bad": 1}, {"h": "R", "d": 200, "u": 300}]
    df = events_to_frame(ev)
    assert len(df) == 2                                   # unknown hand, negative and >2 s holds, malformed rows removed
    assert list(df["HoldTime"]) == [100, 100]


def test_one_row_per_200_keystrokes():
    feats = window_features(events_to_frame(typing(3 * WINDOW + 50)))
    assert len(feats) == 3                                # leftover keystrokes are dropped
    assert list(feats.columns) == FEATURES
    assert not feats.isna().any().any()


def test_asymmetry_is_zero_when_hands_match():
    ev, t = [], 0
    for i in range(WINDOW):
        h = ["L", "R", "L", "L", "R", "R", "S"][i % 7]
        ev.append({"h": h, "d": t, "u": t + (100 if i % 2 else 120)})
        t += 200
    f = window_features(events_to_frame(ev)).iloc[0]
    assert abs(f["asym_mean"]) < 0.05


def test_too_little_typing_gives_no_windows():
    assert window_features(events_to_frame(typing(150))).empty
