import { authFetch } from './api.js';

let pending = null;

/** 동시에 들어온 상태 조회는 요청 하나를 같이 쓴다. 호출한 쪽마다 응답 사본을 받는다. */
export async function fetchHealth() {
    if (!pending) pending = authFetch('/api/health').finally(() => { pending = null; });
    const response = await pending;
    return response?.clone ? response.clone() : response;
}
