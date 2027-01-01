"""Regression test for ScoringEngine.DECODER_COSTS key alignment.

The cost table is keyed by decoder/analyzer ``.name``. If a key doesn't match a
real name, the lookup silently falls back to the default cost and that decoder
is mis-scored. Historically "Lzma"/"Rot13" never matched the real "LZMA"/"ROT13"
and "ZLIB" was missing, so three decoders were mis-costed.
"""

from titan_decoder.core.scoring import ScoringEngine
from titan_decoder.config import Config
from titan_decoder.core.engine import TitanEngine


def test_no_orphan_cost_keys(tmp_path):
    """Compare both directions against the actual registry, including opt-ins."""
    config = Config(tmp_path / "defaults.json")
    config.set("decoders", dict.fromkeys(config.get("decoders"), True))
    engine = TitanEngine(config, load_user_plugins=False)
    decoders = {item.name for item in engine.decoders}
    names = decoders | {item.name for item in engine.analyzers}
    costs = set(ScoringEngine.DECODER_COSTS)
    assert {"Base32", "JavaScriptEmulation", "ASN.1"} <= decoders
    assert costs <= names
    assert decoders <= costs


def test_previously_mismatched_names_are_present():
    for name in ("LZMA", "ROT13", "ZLIB"):
        assert name in ScoringEngine.DECODER_COSTS


def test_rot13_cheaper_than_lzma_in_cost_component():
    # ROT13 (cost 1) must score higher on the cost component than LZMA (cost 4);
    # before the fix both silently resolved to the same default cost.
    rot13_cost = ScoringEngine._decoder_cost_score("ROT13", 0)
    lzma_cost = ScoringEngine._decoder_cost_score("LZMA", 0)
    assert rot13_cost > lzma_cost
