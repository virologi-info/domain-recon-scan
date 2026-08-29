import importlib.util
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parents[1] / "recon-scan.py"
spec = importlib.util.spec_from_file_location("recon_scan", MODULE_PATH)
recon = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recon)


def test_domain_validation_rejects_url_and_port():
    for value in ("https://example.com", "example.com:443", "example.com/path"):
        try:
            recon.normalize_domain(value)
        except ValueError:
            pass
        else:
            raise AssertionError(value)


def test_domain_validation_accepts_normal_domain():
    assert recon.normalize_domain("Example.COM.") == "example.com"


def test_title_extraction_is_bounded_and_normalized():
    body = b"<html><title>  Hello\n World </title></html>"
    assert recon._extract_title(body) == "Hello World"


def test_html_escapes_remote_fields(tmp_path):
    output = tmp_path / "report.html"
    data = {
        "domain": "example.com",
        "timestamp": "now",
        "stats": {"alive": 1, "dead": 0, "http": 1},
        "hosts": [{
            "host": "example.com",
            "records": [("IPv4", "127.0.0.1")],
            "canonical_name": None,
            "http": {"scheme": "https", "status": 200, "server": "<script>x</script>", "title": "ok"},
            "is_alive": True,
        }],
    }
    recon.render_html(data, str(output))
    text = output.read_text()
    assert "<script>x</script>" not in text
    assert "&lt;script&gt;" in text
