import base64
import re
from pathlib import Path
from unittest.mock import patch

import pytest

from titan_decoder.cli import build_parser
from titan_decoder.core.analyzers.carving import EmbeddedPayloadAnalyzer
from titan_decoder.core.analyzers.emulation import X86ShellcodeEmulationAnalyzer
from titan_decoder.decoders.advanced import JavaScriptEmulationDecoder
from titan_decoder.plugins import worker
from titan_decoder.plugins.semver import Version, satisfies, is_manifest_api_compatible


def test_ci_coverage_ratchet():
    ci = (Path(__file__).parents[1] / ".github/workflows/tests.yml").read_text()
    floors = re.findall(r"^\s*pytest .*--cov-fail-under=(\d+)", ci, re.M)
    assert floors and min(map(int, floors)) >= 78


@pytest.mark.parametrize(
    "argv",
    [
        ["--batch", "a", "--file", "b"],
        ["--interactive", "--deep-scan", "a"],
        ["--quiet", "--verbose"],
        ["--no-redaction", "--enable-redaction"],
        ["--doctor", "--plugin-list"],
        ["--quarantine-list", "--quarantine-restore", "a"],
    ],
)
def test_cli_rejects_conflicting_operations(argv):
    with pytest.raises(SystemExit) as error:
        build_parser().parse_args(argv)
    assert error.value.code == 2


def test_carving_probe_reuses_only_the_matching_result():
    analyzer = EmbeddedPayloadAnalyzer()
    data = (
        b'var payload = "'
        + base64.b64encode(b"https://example.test/long/path/to/payload" * 4)
        + b'";'
    )
    with patch.object(analyzer, "carve", wraps=analyzer.carve) as carve:
        assert analyzer.can_analyze(data)
        assert analyzer.analyze(data)
        assert carve.call_count == 1
        assert analyzer.can_analyze(data)
        assert analyzer.analyze(b"unrelated") == []


def test_emulation_runs_once_per_accepted_input():
    analyzer = X86ShellcodeEmulationAnalyzer()
    sample = b"\x68abcd\x68efgh\x68ijkl"
    with patch.object(analyzer.emulator, "run", wraps=analyzer.emulator.run) as run:
        assert analyzer.can_analyze(sample)
        assert analyzer.analyze(sample)
        assert run.call_count == 1
        assert analyzer.analyze(b"unrelated") == []

    decoder = JavaScriptEmulationDecoder()
    source = b"eval(atob('aGVsbG8gd29ybGQ='))"
    with patch.object(decoder, "_decode", wraps=decoder._decode) as decode:
        assert decoder.can_decode(source)
        assert decoder.decode(source) == (b"hello world", True)
        assert decode.call_count == 1
        assert decoder.decode(b"other") == (b"other", False)


def test_plugin_version_precedence_and_requirements():
    versions = ["1.0.0-alpha", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0"]
    assert sorted(map(Version.parse, reversed(versions))) == list(
        map(Version.parse, versions)
    )
    assert Version.parse("1.0.0+build") == Version.parse("1.0")
    assert satisfies("1.2.3", ">=1.2.2, <2.0.0")
    assert satisfies("1.9.0", "^1.2.3")
    assert not satisfies("1.3.0", "~1.2.3")
    assert not is_manifest_api_compatible("1.3", "1.2")
    assert is_manifest_api_compatible("1.2", "1.3")
    with pytest.raises(ValueError):
        Version.parse("01.1.2")
    with pytest.raises(ValueError):
        satisfies("1.2.0", ">1.0,invalid")


def test_worker_validates_transport_and_defaults():
    assert worker._context(None).offline
    with pytest.raises(ValueError):
        worker._bytes({"data": "!"})
    with pytest.raises(ValueError, match="unsupported"):
        worker._invoke(object(), {"operation": "unknown"})

    class Decoder:
        def decode(self, data, context):
            assert context.offline
            return data[::-1], True

    result = worker._invoke(
        Decoder(), {"operation": "decode", "payload": {"data": "YWJj"}}
    )
    assert result == {"data": "Y2Jh", "success": True, "metadata": {}}
