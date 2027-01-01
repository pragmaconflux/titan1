import base64
import io
import struct
import time
import zipfile

import pytest

from titan_decoder.core.analyzers.base import ZipAnalyzer
from titan_decoder.core.detection_rules import CorrelationRulesEngine
from titan_decoder.core.engine import TitanEngine
from titan_decoder.core.resource_manager import ResourceManager
from titan_decoder.core.supervised_analysis import _supervise, AnalysisTerminated
from titan_decoder.decoders.advanced import (
    Ascii85Decoder,
    PowerShellEncodedCommandDecoder,
)
from titan_decoder.decoders.base import (
    Base32Decoder,
    HexDecoder,
    QuotedPrintableDecoder,
    RecursiveBase64Decoder,
)
from titan_decoder.decoders.cfb import decompress_ovba
from titan_decoder.server.service import JobQueue


@pytest.mark.parametrize(
    ("cls", "data"),
    [
        (HexDecoder, b"41424344"),
        (Ascii85Decoder, b"<~z~>"),
        (Base32Decoder, base64.b32encode(b"abcd")),
        (QuotedPrintableDecoder, b"=61=62=63=64"),
        (RecursiveBase64Decoder, base64.b64encode(b"Hello World!")),
    ],
)
def test_decoder_boundary(cls, data):
    size = 12 if cls is RecursiveBase64Decoder else 4
    assert cls(max_output=size - 1).decode(data) == (data, False)
    assert len(cls(max_output=size).decode(data)[0]) == size


def test_multiple_commands_survive_invalid_argument():
    def encoded(text):
        return b"pwsh -enc " + base64.b64encode(text.encode("utf-16le"))

    sample = (
        encoded("Write-Output one")
        + b"; pwsh -enc AAAAAAAAAAAAA; "
        + encoded("Write-Output two")
    )
    assert PowerShellEncodedCommandDecoder().decode(sample) == (
        b"Write-Output one\nWrite-Output two",
        True,
    )


def test_ovba_chunk_boundaries():
    raw = b"\x01\xff\x3f" + b"x" * 4096
    assert decompress_ovba(raw[:-1]) == b""
    assert decompress_ovba(raw, max_output=3) == b"xxx"
    # A copy cannot refer into the previous chunk.
    assert decompress_ovba(raw + struct.pack("<H", 0xB002) + b"\x01\x00\x00") == b""


def test_archive_labels_and_anomaly_reset():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        for name in ("docs/a/report.docx", "docs/b/report.docx"):
            archive.writestr(name, name)
    labels = [name for name, _ in ZipAnalyzer().analyze(buf.getvalue())]
    assert len(set(labels)) == 2
    assert all("/" not in name and name.endswith("report.docx") for name in labels)
    engine = TitanEngine()
    broken = engine.run_analysis(b"PK\x03\x04broken")
    assert broken["anomalies"][0]["analyzer"] == "ZIP"
    assert "parser_anomaly" in broken["analysis_outcome"]["limitations"]
    assert "anomalies" not in engine.run_analysis(buf.getvalue())


def test_detection_resolves_root():
    nodes = [{"parent": 0}, {"parent": None, "entropy": 7.9, "content_preview": "MZ"}]
    assert CorrelationRulesEngine()._detect_encrypted_payload({"nodes": nodes})


def test_expired_lease_cannot_publish_or_fail_new_job(tmp_path):
    queue = JobQueue(tmp_path / "jobs.sqlite")
    queue.enqueue("job")
    old = queue.lease("worker")
    with queue._connect() as db:
        db.execute("UPDATE jobs SET updated=0")
    fresh = queue.lease("worker")
    assert not queue.finish_lease(old, publish=lambda: pytest.fail("stale publication"))
    assert not queue.finish_lease(old, error="late")
    assert queue.finish_lease(fresh)
    assert queue.get("job")["state"] == "completed"


def _blocked_operation(deadline):
    manager = ResourceManager({})
    manager.operation_deadline = deadline
    with manager.timeout_context(1):
        time.sleep(30)


def test_operation_deadline_interrupts_before_run_deadline():
    with pytest.raises(AnalysisTerminated, match="operation_timeout"):
        _supervise(
            _blocked_operation,
            (),
            timeout=10,
            max_memory_mb=512,
            max_output_bytes=100,
            monitor_operations=True,
        )


def test_windows_application_enforces_bounds_by_default(tmp_path, monkeypatch):
    import sys
    from pathlib import Path
    from titan_decoder.config import Config

    if sys.platform != "win32":
        # This matrix also runs the spawned operation test on POSIX.
        return
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    cfg = Config(load_user_config=False)
    report = TitanEngine(cfg).run_application(b"hello")
    assert report["meta"]["supervised"]["max_memory_mb"] == cfg.get("max_memory_mb")
    assert (
        "operation_timeout_unenforced" not in report["analysis_outcome"]["limitations"]
    )
    cfg.set("analysis_timeout_seconds", 0.001)
    with pytest.raises(AnalysisTerminated, match="timeout"):
        TitanEngine(cfg).run_application(b"hello")


def test_bad_tar_and_optional_archive_are_visible():
    from titan_decoder.core.analyzers.base import TarAnalyzer
    from titan_decoder.core.analyzers.structured import OptionalArchiveAnalyzer

    for analyzer, sample in [
        (TarAnalyzer(), b"x" * 257 + b"ustar"),
        (OptionalArchiveAnalyzer(), b"MSCFinvalid"),
    ]:
        assert analyzer.can_analyze(sample)
        assert not analyzer.analyze(sample)
        assert analyzer.anomalies


def test_recursive_limit_checked_before_decoding(monkeypatch):
    data = base64.b64encode(b"payload" * 5)
    decoder = RecursiveBase64Decoder(max_output=4)
    monkeypatch.setattr(
        base64, "b64decode", lambda *a, **kw: pytest.fail("allocated too early")
    )
    assert decoder.can_decode(data)
    assert decoder.decode(data) == (data, False)
