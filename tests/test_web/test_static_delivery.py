"""화면 코드는 업그레이드 직후 새로 받고, 큰 정적 파일과 응답은 압축·캐시한다."""

from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from netwatcher.web.static_delivery import DAILY, REVALIDATE, CachedStaticFiles, CompressionMiddleware


def _app(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "app.js").write_text("console.log('x');\n" * 200)
    (tmp_path / "vendor" / "lib.js").write_text("var lib = 1;\n" * 200)
    app = FastAPI()
    app.add_middleware(CompressionMiddleware)
    app.mount("/js", CachedStaticFiles(directory=str(tmp_path), long_prefixes=("vendor/",)), name="js")

    @app.get("/api/events/1/evidence/download")
    async def evidence():
        return PlainTextResponse("p" * 4096)
    return app


def test_screen_code_revalidates_and_vendor_is_cached_for_a_day(tmp_path):
    with TestClient(_app(tmp_path)) as client:
        first = client.get("/js/app.js", headers={"Accept-Encoding": "gzip"})
        assert first.headers["cache-control"] == REVALIDATE
        assert first.headers["content-encoding"] == "gzip"
        again = client.get("/js/app.js", headers={"If-None-Match": first.headers["etag"]})
        assert again.status_code == 304
        assert again.headers["cache-control"] == REVALIDATE
        assert client.get("/js/vendor/lib.js").headers["cache-control"] == DAILY


def test_evidence_download_is_sent_uncompressed(tmp_path):
    with TestClient(_app(tmp_path)) as client:
        response = client.get("/api/events/1/evidence/download", headers={"Accept-Encoding": "gzip"})
    assert "content-encoding" not in response.headers


def test_korean_locale_has_every_english_key():
    """한국어 화면은 영어 번역으로 대신하지 않으므로, 영어 파일의 구조 키가 한국어 파일에도 있어야 한다."""
    import json
    import re
    from pathlib import Path

    locales = Path(__file__).resolve().parents[2] / "netwatcher" / "web" / "static" / "locales"

    def keys(node, prefix=""):
        found = set()
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else key
            found |= keys(value, path) if isinstance(value, dict) else {path}
        return found

    korean = keys(json.loads((locales / "ko" / "translation.json").read_text(encoding="utf-8")))
    english = keys(json.loads((locales / "en" / "translation.json").read_text(encoding="utf-8")))
    # 한국어 원문을 키로 쓰는 항목은 한국어 화면에서 원문을 그대로 보여 준다.
    structural = {key for key in english if not re.search("[가-힣]", key.split(".")[0])}
    assert sorted(structural - korean) == []
