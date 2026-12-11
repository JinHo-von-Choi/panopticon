"""콘솔 정적 파일과 API 응답의 전송 크기와 재요청을 줄인다."""

from __future__ import annotations

from starlette.middleware.gzip import GZipMiddleware
from starlette.staticfiles import StaticFiles

# 증거 다운로드는 pcap 같은 이진 파일을 흘려보낸다. 압축하지 않고 그대로 보낸다.
_UNCOMPRESSED_PATH_PARTS = ("/evidence",)

# 매번 서버에 바뀌었는지 묻는다. 바뀌지 않았으면 304로 본문 없이 끝난다.
REVALIDATE = "no-cache"
# 업그레이드 때만 바뀌는 큰 파일은 하루 동안 다시 묻지 않는다.
DAILY = "public, max-age=86400"


class CompressionMiddleware:
    """HTTP 응답을 gzip으로 압축한다. 증거 다운로드와 WebSocket은 건드리지 않는다."""

    def __init__(self, app, minimum_size: int = 1024) -> None:
        self.app = app
        self.gzip = GZipMiddleware(app, minimum_size=minimum_size)

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http" and not any(part in scope.get("path", "") for part in _UNCOMPRESSED_PATH_PARTS):
            await self.gzip(scope, receive, send)
        else:
            await self.app(scope, receive, send)


class CachedStaticFiles(StaticFiles):
    """정적 파일에 Cache-Control을 붙인다. long_prefixes로 시작하는 경로만 하루 동안 캐시한다."""

    def __init__(self, *args, cache_control: str = REVALIDATE, long_prefixes: tuple[str, ...] = (), **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.cache_control = cache_control
        self.long_prefixes = long_prefixes

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        if response.status_code in (200, 304):
            daily = self.long_prefixes and path.replace("\\", "/").startswith(self.long_prefixes)
            response.headers["Cache-Control"] = DAILY if daily else self.cache_control
        return response
