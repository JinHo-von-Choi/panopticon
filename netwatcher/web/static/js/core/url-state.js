/** 경보 화면 상태를 주소에 남긴다. 링크를 공유하거나 새로고침해도 같은 보기·필터·경보가 열린다.
 *  형식: #events?view=groups&severity=CRITICAL&q=...&page=2&event=42
 *  보기를 바꾸거나 경보를 새로 열 때만 방문 기록을 하나 남긴다. 필터와 페이지는 현재 기록을 고친다. */
const FILTERS = [['severity', 'filter-severity'], ['q', 'filter-search'], ['since', 'filter-since'],
                 ['until', 'filter-until'], ['status', 'filter-case-status']];
const state = { view: 'list', page: 0, event: null };
let restoring = false;

export function readEventsUrl() {
    const [name, query = ''] = location.hash.slice(1).split('?');
    if (name !== 'events' || !query) return null;
    const params = new URLSearchParams(query);
    return { params, view: params.get('view') || 'list', page: Math.max(0, Number(params.get('page')) || 0),
             event: params.get('event') };
}

/** 주소의 필터 값을 입력란에 넣는다. 목록 조회 전에 부른다. */
export function applyEventsUrlFilters(parsed) {
    if (!parsed) return;
    for (const [key, id] of FILTERS) {
        const element = document.getElementById(id);
        if (element) element.value = parsed.params.get(key) || '';
    }
    Object.assign(state, { view: parsed.view, page: parsed.page, event: parsed.event });
}

/** 주소를 고치는 동안 생기는 변경은 다시 기록하지 않는다. */
export async function restoringUrl(task) {
    restoring = true;
    try { await task(); } finally { restoring = false; }
}

export function updateEventsUrl(change = {}, { push = false } = {}) {
    Object.assign(state, change);
    if (restoring || !document.getElementById('tab-events')?.classList.contains('active')) return;
    const params = new URLSearchParams();
    if (state.view && state.view !== 'list') params.set('view', state.view);
    for (const [key, id] of FILTERS) {
        const value = document.getElementById(id)?.value.trim();
        if (value) params.set(key, value);
    }
    if (state.page > 0) params.set('page', String(state.page));
    if (state.event !== null && state.event !== undefined) params.set('event', String(state.event));
    const query = params.toString();
    const url = location.pathname + location.search + (query ? '#events?' + query : '');
    if (url === location.pathname + location.search + location.hash) return;
    history[push ? 'pushState' : 'replaceState'](null, '', url);
}

// 상세 패널을 어떤 방법으로 닫든(Esc, 닫기 버튼, 바깥 누르기) 주소에서 경보 번호를 뺀다.
window.addEventListener('nw-drawer-closed', event => {
    if (event.detail?.id === 'modal-overlay') updateEventsUrl({ event: null });
});
