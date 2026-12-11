/** 경보 화면의 보기 전환: 개별 경보, 반복 경보 묶음, 처리 우선순위. 필터와 상세 패널은 함께 쓴다. */
import { featureEnabled } from '../core/capabilities.js';
import { updateEventsUrl } from '../core/url-state.js';

const VIEWS = ['list', 'groups', 'priorities'];
let current = 'list';

export function currentEventView() { return current; }

export function setEventView(view, { notify = true } = {}) {
    if (!VIEWS.includes(view)) view = 'list';
    if (view === 'groups' && !featureEnabled('event_groups')) view = 'list';
    if (view === 'priorities' && !featureEnabled('investigation_priorities')) view = 'list';
    current = view;
    document.querySelectorAll('[data-event-view]').forEach(button => {
        const selected = button.dataset.eventView === view;
        button.setAttribute('aria-selected', String(selected));
        button.classList.toggle('btn-accent', selected);
    });
    const tab = document.getElementById('tab-events');
    if (!tab) return;
    tab.dataset.eventView = view;
    const groups = document.getElementById('event-groups-panel');
    const overview = tab.querySelector('.overview-details');
    if (view === 'groups' && groups && !groups.open) groups.open = true;
    if (view === 'priorities' && overview && !overview.open) overview.open = true;
    if (notify) {
        updateEventsUrl({ view }, { push: true });
        window.dispatchEvent(new CustomEvent('nw-event-view-changed', { detail: { view } }));
    }
}

export function initEventViews() {
    document.querySelectorAll('[data-event-view]').forEach(button => {
        button.addEventListener('click', () => setEventView(button.dataset.eventView));
    });
}

/** 기능 확인 뒤 쓸 수 없는 보기 버튼을 숨긴다. */
export function refreshEventViewButtons() {
    const groups = document.querySelector('[data-event-view="groups"]');
    const priorities = document.querySelector('[data-event-view="priorities"]');
    if (groups) groups.hidden = !featureEnabled('event_groups');
    if (priorities) priorities.hidden = !featureEnabled('investigation_priorities');
    document.getElementById('event-view-switch').hidden = Boolean(groups?.hidden && priorities?.hidden);
    setEventView(current, { notify: false });
}
